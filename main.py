"""FastAPI service wrapping the same engine used by the live demo.

Run:  pip install -r requirements.txt && uvicorn backend.main:app --reload
Docs: http://localhost:8000/docs
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
from analyze import analyze, CATEGORIES  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from pydantic import BaseModel, Field  # noqa: E402

app = FastAPI(title="GuardrailForge", version="1.0.0",
              description="LLM prompt firewall: injection, jailbreak, PII and secret-exfiltration screening.")


class Policy(BaseModel):
    block_threshold: int = 70
    review_threshold: int = 35
    enabled_categories: list[str] = Field(default_factory=lambda: list(CATEGORIES))
    custom_phrases: list[str] = []


class AnalyzeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    policy: Policy = Policy()


@app.get("/health")
def health():
    return {"service": "GuardrailForge", "status": "ok", "categories": CATEGORIES}


@app.post("/analyze")
def analyze_prompt(req: AnalyzeRequest):
    return analyze(req.text, req.policy.model_dump())
