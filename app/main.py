import os, hmac, hashlib, secrets, json, math
from datetime import datetime, date, timedelta, timezone
from typing import Optional
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Date, Text, Boolean, ForeignKey
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.pool import NullPool

IS_VERCEL = os.getenv('VERCEL') == '1'
SECRET = os.getenv('BRIJ_SECRET_KEY')
if not SECRET:
    if IS_VERCEL:
        raise RuntimeError('Set BRIJ_SECRET_KEY in the Vercel project environment settings.')
    SECRET = secrets.token_hex(32)
BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / 'static'
DATABASE_URL = os.getenv('DATABASE_URL')
if not DATABASE_URL:
    if IS_VERCEL:
        raise RuntimeError('Set DATABASE_URL to a persistent PostgreSQL database before deploying to Vercel.')
    DATABASE_URL = 'sqlite:///./brij_portal.db'
elif DATABASE_URL.startswith('postgres://'):
    DATABASE_URL = DATABASE_URL.replace('postgres://', 'postgresql://', 1)
if IS_VERCEL and DATABASE_URL.startswith('sqlite'):
    raise RuntimeError('SQLite is not persistent on Vercel. Configure a PostgreSQL DATABASE_URL.')
engine_options = {}
if not DATABASE_URL.startswith('sqlite'):
    engine_options = {'poolclass': NullPool, 'connect_args': {'connect_timeout': 10}}
engine = create_engine(
    DATABASE_URL,
    **({'connect_args': {'check_same_thread': False}} if DATABASE_URL.startswith('sqlite') else engine_options),
    pool_pre_ping=True,
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()

class User(Base):
    __tablename__='users'
    id=Column(Integer,primary_key=True); name=Column(String(140),nullable=False); email=Column(String(180),unique=True,index=True,nullable=False)
    password_hash=Column(String(300),nullable=False); role=Column(String(40),default='Staff'); department=Column(String(100),default='Operations')
    phone=Column(String(40)); active=Column(Boolean,default=True); created_at=Column(DateTime,default=datetime.utcnow)
class Customer(Base):
    __tablename__='customers'
    id=Column(Integer,primary_key=True); company=Column(String(180),nullable=False); contact=Column(String(140)); email=Column(String(180)); phone=Column(String(50)); service=Column(String(120)); stage=Column(String(50),default='Lead'); value=Column(Float,default=0); next_followup=Column(Date); notes=Column(Text); created_at=Column(DateTime,default=datetime.utcnow)
class Attendance(Base):
    __tablename__='attendance'
    id=Column(Integer,primary_key=True); user_id=Column(Integer,ForeignKey('users.id')); work_date=Column(Date,default=date.today); clock_in=Column(DateTime); clock_out=Column(DateTime)
    in_lat=Column(Float); in_lng=Column(Float); out_lat=Column(Float); out_lng=Column(Float); in_accuracy=Column(Float); out_accuracy=Column(Float); status=Column(String(40),default='Present'); note=Column(Text)
class DailyReport(Base):
    __tablename__='daily_reports'
    id=Column(Integer,primary_key=True); user_id=Column(Integer,ForeignKey('users.id')); report_date=Column(Date,default=date.today); summary=Column(Text); completed=Column(Text); challenges=Column(Text); priorities=Column(Text); metrics=Column(Text); status=Column(String(40),default='Submitted'); reviewer_note=Column(Text); created_at=Column(DateTime,default=datetime.utcnow)
class Onboarding(Base):
    __tablename__='onboarding'
    id=Column(Integer,primary_key=True); full_name=Column(String(140)); email=Column(String(180)); phone=Column(String(50)); department=Column(String(100)); position=Column(String(120)); start_date=Column(Date); next_of_kin=Column(String(140)); next_of_kin_phone=Column(String(50)); address=Column(Text); checklist=Column(Text,default='{}'); status=Column(String(40),default='In progress'); created_at=Column(DateTime,default=datetime.utcnow)
class LeaveRequest(Base):
    __tablename__='leave_requests'
    id=Column(Integer,primary_key=True); user_id=Column(Integer,ForeignKey('users.id')); leave_type=Column(String(60)); start_date=Column(Date); end_date=Column(Date); reason=Column(Text); status=Column(String(40),default='Pending'); created_at=Column(DateTime,default=datetime.utcnow)
class Audit(Base):
    __tablename__='audit'
    id=Column(Integer,primary_key=True); actor_id=Column(Integer); action=Column(String(120)); entity=Column(String(80)); entity_id=Column(Integer); details=Column(Text); created_at=Column(DateTime,default=datetime.utcnow)

def db():
    s=SessionLocal()
    try: yield s
    finally: s.close()
def hash_password(p):
    salt=secrets.token_hex(16); digest=hashlib.pbkdf2_hmac('sha256',p.encode(),salt.encode(),260000).hex(); return f'{salt}${digest}'
def verify_password(p, stored):
    try:
        salt,digest=stored.split('$',1); return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',p.encode(),salt.encode(),260000).hex(),digest)
    except: return False
def token_for(user):
    import base64
    payload=json.dumps({'sub':user.id,'exp':int((datetime.now(timezone.utc)+timedelta(hours=12)).timestamp())}).encode(); body=base64.urlsafe_b64encode(payload).decode().rstrip('='); sig=hmac.new(SECRET.encode(),body.encode(),hashlib.sha256).hexdigest(); return body+'.'+sig
def current_user(authorization: Optional[str]=Header(None), s:Session=Depends(db)):
    import base64
    if not authorization or not authorization.startswith('Bearer '): raise HTTPException(401,'Please sign in')
    try:
        body,sig=authorization[7:].split('.'); expected=hmac.new(SECRET.encode(),body.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError()
        payload=json.loads(base64.urlsafe_b64decode(body+'='*((4-len(body)%4)%4)))
        if payload['exp'] < int(datetime.now(timezone.utc).timestamp()): raise ValueError()
        user=s.get(User,int(payload['sub']))
        if not user or not user.active: raise ValueError()
        return user
    except: raise HTTPException(401,'Session expired. Sign in again.')
def require(*roles):
    def check(u:User=Depends(current_user)):
        if u.role not in roles: raise HTTPException(403,'You do not have permission for this action')
        return u
    return check
def audit(s,u,action,entity,eid=None,details=''):
    s.add(Audit(actor_id=u.id,action=action,entity=entity,entity_id=eid,details=details)); s.commit()
def user_dict(u): return {'id':u.id,'name':u.name,'email':u.email,'role':u.role,'department':u.department,'phone':u.phone,'active':u.active}
def distance_m(lat1,lon1,lat2,lon2):
    r=6371000; p1=math.radians(lat1); p2=math.radians(lat2); dp=math.radians(lat2-lat1); dl=math.radians(lon2-lon1)
    a=math.sin(dp/2)**2+math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2*r*math.asin(math.sqrt(a))
def manager(u): return u.role in ['MD','HR/Admin','Operations Manager','Area Manager','Supervisor']
def serialize(obj):
    out={c.name:getattr(obj,c.name) for c in obj.__table__.columns}
    for k,v in list(out.items()):
        if isinstance(v,(date,datetime)): out[k]=v.isoformat()
    return out

app=FastAPI(title='BRIJ Logis Management Portal',version='1.0.0')
app.mount('/static',StaticFiles(directory=str(STATIC_DIR)),name='static')
@app.get('/',response_class=HTMLResponse)
def home():
    with open(STATIC_DIR/'index.html',encoding='utf8') as f: return f.read()

class LoginIn(BaseModel): email:str; password:str
class PasswordIn(BaseModel): current_password:str; new_password:str=Field(min_length=8)
class UserIn(BaseModel): name:str; email:str; password:str=Field(min_length=8); role:str='Staff'; department:str='Operations'; phone:Optional[str]=None
class CustomerIn(BaseModel): company:str; contact:Optional[str]=None; email:Optional[str]=None; phone:Optional[str]=None; service:Optional[str]=None; stage:str='Lead'; value:float=0; next_followup:Optional[date]=None; notes:Optional[str]=None
class LocationIn(BaseModel): latitude:float; longitude:float; accuracy:Optional[float]=None; note:Optional[str]=None
class ReportIn(BaseModel): summary:str; completed:Optional[str]=''; challenges:Optional[str]=''; priorities:Optional[str]=''; metrics:Optional[str]=''
class ReviewIn(BaseModel): status:str; reviewer_note:Optional[str]=''
class OnboardIn(BaseModel): full_name:str; email:str; phone:Optional[str]=None; department:Optional[str]=None; position:Optional[str]=None; start_date:Optional[date]=None; next_of_kin:Optional[str]=None; next_of_kin_phone:Optional[str]=None; address:Optional[str]=None
class ChecklistIn(BaseModel): checklist:dict; status:Optional[str]=None
class LeaveIn(BaseModel): leave_type:str; start_date:date; end_date:date; reason:str

@app.on_event('startup')
def seed():
    Base.metadata.create_all(engine)
    with SessionLocal() as s:
        email = os.getenv('BRIJ_ADMIN_EMAIL', 'admin@brij.ng').strip().lower()
        password = os.getenv('BRIJ_ADMIN_PASSWORD') or 'BrijChange123!'
        existing = s.query(User).filter_by(email=email).first()
        if not existing:
            s.add(User(name='BRIJ System Administrator',email=email,password_hash=hash_password(password),role='MD',department='Management'))
        else:
            existing.password_hash = hash_password(password)
            existing.active = True
        s.commit()
@app.post('/api/login')
def login(data:LoginIn,s:Session=Depends(db)):
    u=s.query(User).filter_by(email=data.email.lower()).first()
    if not u or not u.active or not verify_password(data.password,u.password_hash): raise HTTPException(401,'Invalid email or password')
    return {'token':token_for(u),'user':user_dict(u)}
@app.post('/api/signup')
def signup(data:UserIn,s:Session=Depends(db)):
    if s.query(User).filter_by(email=data.email.lower()).first(): raise HTTPException(409,'Email already exists')
    x=User(name=data.name,email=data.email.lower(),password_hash=hash_password(data.password),role='MD',department=data.department or 'Management',phone=data.phone); s.add(x); s.commit(); return {'token':token_for(x),'user':user_dict(x)}
@app.get('/api/me')
def me(u:User=Depends(current_user)): return user_dict(u)
@app.post('/api/change-password')
def change_password(d:PasswordIn,s:Session=Depends(db),u:User=Depends(current_user)):
    if not verify_password(d.current_password,u.password_hash): raise HTTPException(400,'Current password is incorrect')
    u.password_hash=hash_password(d.new_password); s.commit(); audit(s,u,'changed password','user',u.id); return {'ok':True}

@app.get('/api/dashboard')
def dashboard(s:Session=Depends(db),u:User=Depends(current_user)):
    today=date.today(); users=s.query(User).filter_by(active=True).count(); attended=s.query(Attendance).filter_by(work_date=today).count()
    pending=s.query(DailyReport).filter_by(report_date=today,status='Submitted').count(); leads=s.query(Customer).filter(Customer.stage.in_(['Lead','Contacted','Qualified','Proposal'])).count()
    recent=s.query(DailyReport).order_by(DailyReport.created_at.desc()).limit(5).all()
    return {'staff':users,'attendance_today':attended,'attendance_rate':round(attended/users*100) if users else 0,'pending_reports':pending,'open_leads':leads,'customers':s.query(Customer).count(),'recent_reports':[{'id':r.id,'user':s.get(User,r.user_id).name if s.get(User,r.user_id) else 'Unknown','summary':r.summary,'status':r.status,'date':r.report_date.isoformat()} for r in recent]}

@app.get('/api/users')
def users(s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin','Operations Manager','Area Manager','Supervisor'))): return [user_dict(x) for x in s.query(User).order_by(User.name).all()]
@app.post('/api/users')
def add_user(d:UserIn,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin'))):
    if s.query(User).filter_by(email=d.email.lower()).first(): raise HTTPException(409,'Email already exists')
    x=User(name=d.name,email=d.email.lower(),password_hash=hash_password(d.password),role=d.role,department=d.department,phone=d.phone); s.add(x); s.commit(); audit(s,u,'created','user',x.id); return user_dict(x)
@app.patch('/api/users/{uid}/deactivate')
def deactivate(uid:int,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin'))):
    x=s.get(User,uid)
    if not x: raise HTTPException(404,'Staff member not found')
    x.active=False; s.commit(); audit(s,u,'deactivated','user',uid); return {'ok':True}

@app.get('/api/customers')
def customers(s:Session=Depends(db),u:User=Depends(current_user)): return [serialize(x) for x in s.query(Customer).order_by(Customer.created_at.desc()).all()]
@app.post('/api/customers')
def add_customer(d:CustomerIn,s:Session=Depends(db),u:User=Depends(current_user)):
    x=Customer(**d.model_dump()); s.add(x); s.commit(); audit(s,u,'created','customer',x.id); return serialize(x)
@app.patch('/api/customers/{cid}')
def update_customer(cid:int,d:CustomerIn,s:Session=Depends(db),u:User=Depends(current_user)):
    x=s.get(Customer,cid)
    if not x: raise HTTPException(404,'Customer not found')
    for k,v in d.model_dump().items(): setattr(x,k,v)
    s.commit(); audit(s,u,'updated','customer',cid); return serialize(x)

@app.post('/api/attendance/clock-in')
def clock_in(d:LocationIn,s:Session=Depends(db),u:User=Depends(current_user)):
    today=date.today(); existing=s.query(Attendance).filter_by(user_id=u.id,work_date=today).first()
    if existing and existing.clock_in: raise HTTPException(409,'You have already clocked in today')
    # Set an organisation-approved site in environment variables before enforcing a geofence.
    office_lat=os.getenv('ATTENDANCE_LATITUDE'); office_lon=os.getenv('ATTENDANCE_LONGITUDE'); radius=float(os.getenv('ATTENDANCE_RADIUS_METERS','500'))
    distance=distance_m(d.latitude,d.longitude,float(office_lat),float(office_lon)) if office_lat and office_lon else None
    status='Present' if distance is None or distance<=radius else 'Location exception'
    x=existing or Attendance(user_id=u.id,work_date=today); x.clock_in=datetime.utcnow(); x.in_lat=d.latitude; x.in_lng=d.longitude; x.in_accuracy=d.accuracy; x.status=status; x.note=d.note
    s.add(x); s.commit(); audit(s,u,'clocked in','attendance',x.id,f'GPS distance={round(distance) if distance is not None else "not configured"}m'); return {**serialize(x),'distance_m':round(distance) if distance is not None else None,'geofence_radius_m':radius}
@app.post('/api/attendance/clock-out')
def clock_out(d:LocationIn,s:Session=Depends(db),u:User=Depends(current_user)):
    x=s.query(Attendance).filter_by(user_id=u.id,work_date=date.today()).first()
    if not x or not x.clock_in: raise HTTPException(400,'Clock in before clocking out')
    if x.clock_out: raise HTTPException(409,'You have already clocked out')
    x.clock_out=datetime.utcnow(); x.out_lat=d.latitude; x.out_lng=d.longitude; x.out_accuracy=d.accuracy; s.commit(); audit(s,u,'clocked out','attendance',x.id); return serialize(x)
@app.get('/api/attendance')
def attendance(s:Session=Depends(db),u:User=Depends(current_user)):
    q=s.query(Attendance)
    if not manager(u): q=q.filter_by(user_id=u.id)
    return [{**serialize(x),'staff_name':s.get(User,x.user_id).name if s.get(User,x.user_id) else 'Unknown'} for x in q.order_by(Attendance.work_date.desc()).limit(300).all()]

@app.post('/api/reports')
def submit_report(d:ReportIn,s:Session=Depends(db),u:User=Depends(current_user)):
    if s.query(DailyReport).filter_by(user_id=u.id,report_date=date.today()).first(): raise HTTPException(409,'You have already submitted a report today')
    x=DailyReport(user_id=u.id,**d.model_dump()); s.add(x); s.commit(); audit(s,u,'submitted','daily_report',x.id); return serialize(x)
@app.get('/api/reports')
def reports(s:Session=Depends(db),u:User=Depends(current_user)):
    q=s.query(DailyReport)
    if not manager(u): q=q.filter_by(user_id=u.id)
    return [{**serialize(x),'staff_name':s.get(User,x.user_id).name if s.get(User,x.user_id) else 'Unknown'} for x in q.order_by(DailyReport.report_date.desc()).limit(300).all()]
@app.patch('/api/reports/{rid}/review')
def review_report(rid:int,d:ReviewIn,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin','Operations Manager','Area Manager','Supervisor'))):
    if d.status not in ['Approved','Needs revision']: raise HTTPException(400,'Invalid review status')
    x=s.get(DailyReport,rid)
    if not x: raise HTTPException(404,'Report not found')
    x.status=d.status; x.reviewer_note=d.reviewer_note; s.commit(); audit(s,u,'reviewed','daily_report',rid,d.status); return serialize(x)

@app.get('/api/onboarding')
def onboardings(s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin','Operations Manager'))): return [serialize(x) for x in s.query(Onboarding).order_by(Onboarding.created_at.desc()).all()]
@app.post('/api/onboarding')
def add_onboarding(d:OnboardIn,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin'))):
    x=Onboarding(**d.model_dump()); s.add(x); s.commit(); audit(s,u,'created','onboarding',x.id); return serialize(x)
@app.patch('/api/onboarding/{oid}')
def update_onboarding(oid:int,d:ChecklistIn,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin'))):
    x=s.get(Onboarding,oid)
    if not x: raise HTTPException(404,'Onboarding record not found')
    x.checklist=json.dumps(d.checklist); x.status=d.status or x.status; s.commit(); audit(s,u,'updated','onboarding',oid); return serialize(x)

@app.post('/api/leave')
def request_leave(d:LeaveIn,s:Session=Depends(db),u:User=Depends(current_user)):
    if d.end_date<d.start_date: raise HTTPException(400,'End date cannot be before start date')
    x=LeaveRequest(user_id=u.id,**d.model_dump()); s.add(x); s.commit(); audit(s,u,'requested','leave',x.id); return serialize(x)
@app.get('/api/leave')
def leaves(s:Session=Depends(db),u:User=Depends(current_user)):
    q=s.query(LeaveRequest)
    if not manager(u): q=q.filter_by(user_id=u.id)
    return [{**serialize(x),'staff_name':s.get(User,x.user_id).name if s.get(User,x.user_id) else 'Unknown'} for x in q.order_by(LeaveRequest.created_at.desc()).all()]
@app.patch('/api/leave/{lid}')
def decide_leave(lid:int,d:ReviewIn,s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin','Operations Manager','Area Manager'))):
    x=s.get(LeaveRequest,lid)
    if not x: raise HTTPException(404,'Leave request not found')
    if d.status not in ['Approved','Declined']: raise HTTPException(400,'Invalid leave status')
    x.status=d.status; s.commit(); audit(s,u,'decided','leave',lid,d.status); return serialize(x)
@app.get('/api/audit')
def audit_log(s:Session=Depends(db),u:User=Depends(require('MD','HR/Admin'))): return [serialize(x) for x in s.query(Audit).order_by(Audit.created_at.desc()).limit(500).all()]
@app.get('/api/health')
def health(): return {'status':'ok','application':'BRIJ Logis Management Portal'}

seed()
