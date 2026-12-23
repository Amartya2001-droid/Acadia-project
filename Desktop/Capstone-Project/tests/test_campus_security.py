"""Synthetic FastAPI calls, real JWT verification, fake data services only."""
import importlib.util
import os
import sys
import types
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
class Collection:
    def __init__(self, rows): self.rows = rows
    async def find_one(self, query, *args):
        return next((row for row in self.rows if all(row.get(k) == v for k,v in query.items())), None)

class Mongo:
    def __init__(self,*args):
        self.users = Collection([{"id":"owner","email_verified":True},{"id":"other","email_verified":True},{"id":"unverified","email_verified":False}])
        self.incidents = Collection([{"id":"sample","user_id":"owner","incident_type":"test","location_lat":0.0,"location_lng":0.0,"description":"synthetic fixture","is_anonymous":False,"wants_contact":False,"created_at":datetime.now(timezone.utc)}])
    def __getitem__(self,key): return self
    def close(self): pass

class CampusSecurity(unittest.TestCase):
    def test_app_entrypoints(self):
        motor = types.ModuleType("motor")
        asyncio = types.ModuleType("motor.motor_asyncio")
        asyncio.AsyncIOMotorClient = Mongo
        firebase = types.ModuleType("firebase_admin")
        firebase.credentials = types.SimpleNamespace()
        firebase.firestore = types.SimpleNamespace()
        with patch.dict(sys.modules, {"motor":motor,"motor.motor_asyncio":asyncio,"firebase_admin":firebase}), patch.dict(os.environ, {"MONGO_URL":"mongodb://unused.invalid","JWT_SECRET":"local-only-synthetic-test-secret-no-deployment","CORS_ORIGINS":""}):
            spec = importlib.util.spec_from_file_location("campus_test",ROOT/"campus-safety-hub/backend/server.py")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            client = TestClient(module.app)
            self.assertEqual(client.get("/api/health").status_code,200)
            for user, expected in (("owner",200),("other",404),("unverified",401),("missing",401)):
                token=module.create_access_token({"sub":user})
                self.assertEqual(client.get("/api/incidents/sample",headers={"Authorization":"Bearer "+token}).status_code,expected)
            self.assertEqual(client.get("/api/incidents/sample").status_code,401)
            self.assertEqual(client.get("/api/incidents/sample",headers={"Authorization":"Bearer invalid"}).status_code,401)
            self.assertEqual(client.post("/api/auth/signup",json={"full_name":"Synthetic","email":"person@example.com","phone":"0000000","password":"not-a-real-password"}).status_code,403)
            self.assertEqual(client.put("/api/escorts/sample/assign").status_code,410)
            self.assertEqual(client.post("/api/seed").status_code,410)
