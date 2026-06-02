from sqlalchemy import create_engine, Column, Integer, String, Float, Text, DateTime, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime
from src.utils.config import DB_PATH

Base = declarative_base()
engine = create_engine(f"sqlite:///{DB_PATH}")
Session = sessionmaker(bind=engine)

class ScriptRun(Base):
    __tablename__ = "script_runs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    requirement = Column(Text, nullable=False)
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    total_iterations = Column(Integer, default=0)
    final_score = Column(Float, default=0.0)
    converged = Column(Boolean, default=False)
    final_script = Column(Text, nullable=True)
    status = Column(String(20), default="running")

class Iteration(Base):
    __tablename__ = "iterations"
    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(Integer, nullable=False)
    iteration_num = Column(Integer, nullable=False)
    script_version = Column(Text, nullable=False)
    static_score = Column(Float, default=0.0)
    exploit_found = Column(Boolean, default=False)
    exploit_code = Column(Text, nullable=True)
    exploit_succeeded = Column(Boolean, default=False)
    vulnerability_report = Column(Text, nullable=True)
    functional_tests_passed = Column(Boolean, default=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

class ExploitLog(Base):
    __tablename__ = "exploit_logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(Integer, nullable=False)
    iteration_num = Column(Integer, nullable=False)
    exploit_type = Column(String(50), nullable=True)
    exploit_code = Column(Text, nullable=True)
    sandbox_output = Column(Text, nullable=True)
    succeeded = Column(Boolean, default=False)
    severity = Column(String(20), nullable=True)
    cwe_id = Column(String(20), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow)

def init_db():
    Base.metadata.create_all(engine)

def get_session():
    return Session()
