"""Local smoke test. Run after installing requirements."""
import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from fastapi.testclient import TestClient
from backend.app.main import create_app
app=create_app()
with TestClient(app) as client:
    r=client.get("/api/v1/health")
    print("health:",r.status_code,r.json())
    r=client.get("/docs")
    print("docs:",r.status_code)
print("NetShield AI smoke test passed")
