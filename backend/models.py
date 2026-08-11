from sqlalchemy import Column, String, Text, DateTime, Boolean, Integer
from database import Base
import uuid
from datetime import datetime

class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True, index=True, default=lambda: str(uuid.uuid4()))
    cloud_provider = Column(String, index=True) # AWS, Azure, EntraID
    region = Column(String, index=True)         # us-east-1, Global, eu-central-1
    service_type = Column(String, index=True)   # IAM, EC2, S3, Network, CloudTrail
    resource_id = Column(String)
    finding_title = Column(String)
    why_it_matters = Column(Text)
    evidence = Column(Text)
    cis_benchmark = Column(String)
    is_compliant = Column(Boolean, default=False)
    risk_level = Column(String)                 # CRITICAL, HIGH, MEDIUM, LOW, PASSED
    remediation = Column(Text)
    timestamp = Column(DateTime, default=datetime.utcnow)

class AssessmentHistory(Base):
    __tablename__ = "assessment_history"
    
    id = Column(String, primary_key=True, index=True, default=lambda: str(uuid.uuid4()))
    timestamp = Column(DateTime, default=datetime.utcnow)
    provider = Column(String, default="AWS")
    score_grade = Column(String)
    resources_scanned = Column(Integer)
    status = Column(String, default="Completed")
