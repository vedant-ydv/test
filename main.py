from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String, Float, ForeignKey, Boolean
from sqlalchemy.orm import sessionmaker, Session, relationship, declarative_base
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import JWTError, jwt
from typing import List, Optional
from datetime import datetime, timedelta

# --- CONFIGURATION ---
DATABASE_URL = "sqlite:///./fitplanhub.db"
SECRET_KEY = "mvp_secret_key_change_this_in_production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 3000

# --- DATABASE SETUP ---
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# --- MODELS ---
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    role = Column(String)  # 'trainer' or 'user'
    
    # Relationships
    plans = relationship("Plan", back_populates="trainer")
    subscriptions = relationship("Subscription", back_populates="user")
    
    # Simple Follow System
    following = relationship("Follow", foreign_keys="[Follow.follower_id]", back_populates="follower")

class Follow(Base):
    __tablename__ = "follows"
    id = Column(Integer, primary_key=True, index=True)
    follower_id = Column(Integer, ForeignKey("users.id"))
    trainer_id = Column(Integer, ForeignKey("users.id"))
    
    follower = relationship("User", foreign_keys=[follower_id], back_populates="following")

class Plan(Base):
    __tablename__ = "plans"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(String) # Public preview
    workout_data = Column(String) # Premium content
    price = Column(Float)
    duration_days = Column(Integer)
    trainer_id = Column(Integer, ForeignKey("users.id"))
    
    trainer = relationship("User", back_populates="plans")

class Subscription(Base):
    __tablename__ = "subscriptions"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    plan_id = Column(Integer, ForeignKey("plans.id"))
    
    user = relationship("User", back_populates="subscriptions")

Base.metadata.create_all(bind=engine)

# --- SECURITY & AUTH ---
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None: raise HTTPException(status_code=401)
    except JWTError:
        raise HTTPException(status_code=401)
    
    user = db.query(User).filter(User.email == email).first()
    if user is None: raise HTTPException(status_code=401)
    return user

# --- PYDANTIC SCHEMAS ---
class UserCreate(BaseModel):
    email: str
    password: str
    role: str # 'trainer' or 'user'

class PlanCreate(BaseModel):
    title: str
    description: str
    workout_data: str
    price: float
    duration_days: int

class PlanResponse(BaseModel):
    id: int
    title: str
    description: str
    price: float
    duration_days: int
    trainer_id: int
    is_subscribed: bool = False
    workout_data: Optional[str] = None

    class Config:
        from_attributes = True

# --- API ENDPOINTS ---
app = FastAPI()

@app.post("/auth/signup")
def signup(user: UserCreate, db: Session = Depends(get_db)):
    # Hash the password
    hashed_pw = pwd_context.hash(user.password)
    # Create user object
    db_user = User(email=user.email, hashed_password=hashed_pw, role=user.role)
    db.add(db_user)
    db.commit()
    return {"msg": "User created"}

@app.post("/token")
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == form_data.username).first()
    if not user or not pwd_context.verify(form_data.password, user.hashed_password):
        raise HTTPException(status_code=400, detail="Incorrect credentials")
    
    token = create_access_token(data={"sub": user.email, "role": user.role, "id": user.id})
    return {"access_token": token, "token_type": "bearer", "role": user.role}

@app.post("/plans", response_model=PlanResponse)
def create_plan(plan: PlanCreate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    if current_user.role != 'trainer':
        raise HTTPException(status_code=403, detail="Only trainers can create plans")
    new_plan = Plan(**plan.dict(), trainer_id=current_user.id)
    db.add(new_plan)
    db.commit()
    db.refresh(new_plan)
    return new_plan

@app.get("/plans", response_model=List[PlanResponse])
def get_plans(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    plans = db.query(Plan).all()
    results = []
    
    sub_ids = [sub.plan_id for sub in db.query(Subscription).filter(Subscription.user_id == current_user.id).all()]
    
    for p in plans:
        is_owned = p.id in sub_ids or p.trainer_id == current_user.id
        results.append(PlanResponse(
            id=p.id,
            title=p.title,
            description=p.description,
            price=p.price,
            duration_days=p.duration_days,
            trainer_id=p.trainer_id,
            is_subscribed=is_owned,
            workout_data=p.workout_data if is_owned else None
        ))
    return results

@app.post("/plans/{plan_id}/subscribe")
def subscribe(plan_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    if current_user.role == 'trainer':
         raise HTTPException(status_code=400, detail="Trainers cannot subscribe")
    
    exists = db.query(Subscription).filter_by(user_id=current_user.id, plan_id=plan_id).first()
    if exists:
        return {"msg": "Already subscribed"}
    
    new_sub = Subscription(user_id=current_user.id, plan_id=plan_id)
    db.add(new_sub)
    db.commit()
    return {"msg": "Subscription successful"}

@app.post("/follow/{trainer_id}")
def follow_trainer(trainer_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    exists = db.query(Follow).filter_by(follower_id=current_user.id, trainer_id=trainer_id).first()
    if not exists:
        db.add(Follow(follower_id=current_user.id, trainer_id=trainer_id))
        db.commit()
    return {"msg": "Followed"}