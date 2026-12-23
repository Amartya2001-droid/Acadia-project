"""Exercise the actual ASGI route entry points with fake identity and DB services."""
import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]

class FakeCollection:
    def find(self, *args):
        return self
    async def to_list(self, *args):
        return []

class FakeMongo:
    def __init__(self, *args):
        pass
    def __getitem__(self, key):
        return self
    def __getattr__(self, key):
        return FakeCollection()
    def close(self):
        pass

class DashboardSecurity(unittest.TestCase):
    def test_access_policy(self):
        motor = types.ModuleType("motor")
        asyncio = types.ModuleType("motor.motor_asyncio")
        asyncio.AsyncIOMotorClient = FakeMongo
        firebase = types.ModuleType("firebase_admin")
        firebase.get_app = lambda: types.SimpleNamespace(project_id="synthetic-test")
        def verify(token, *, app, check_revoked):
            assert check_revoked and app.project_id == "synthetic-test"
            if token == "invalid":
                raise ValueError("invalid")
            return {"role": token, "email_verified": token != "unverified"}
        firebase.auth = types.SimpleNamespace(verify_id_token=verify)
        with patch.dict(sys.modules, {"motor": motor, "motor.motor_asyncio": asyncio,
                                      "firebase_admin": firebase}), patch.dict(os.environ,
                    {"MONGO_URL":"mongodb://unused.invalid", "DB_NAME":"synthetic-test",
                     "FIREBASE_PROJECT_ID":"synthetic-test", "CORS_ORIGINS":""}):
            for name in ("Dashboard", "User-App"):
                with self.subTest(name=name):
                    spec = importlib.util.spec_from_file_location("dashboard_test", ROOT/name/"backend/server.py")
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    client = TestClient(module.app)
                    self.assertEqual(client.get("/api/health").status_code, 200)
                    for token, status in ((None,401),("invalid",401),("student",403),("unverified",403),("officer",200),("admin",200)):
                        headers = {"Authorization":"Bearer "+token} if token else {}
                        self.assertEqual(client.get("/api/alerts",headers=headers).status_code,status)
                    self.assertEqual(client.get("/api/users",headers={"Authorization":"Bearer officer"}).status_code,403)
                    self.assertEqual(client.get("/api/users",headers={"Authorization":"Bearer admin"}).status_code,200)
                    self.assertEqual(client.post("/api/seed-demo-data",headers={"Authorization":"Bearer admin"}).status_code,410)

if __name__ == "__main__":
    unittest.main()
