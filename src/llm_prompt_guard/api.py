"""
FastAPI server for llm-prompt-guard.
Provides a simple HTTP API for prompt injection detection.
"""

import sys
import json
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .detector import detect, detect_batch
from . import __version__

app = FastAPI(
    title="LLM Prompt Guard",
    description="Lightweight LLM prompt injection detector — OWASP LLM01 focused",
    version=__version__,
)

# Only allow localhost — this is NOT a public API service
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:*", "http://127.0.0.1:*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    prompt: str = Field(..., description="The user prompt to scan")
    threshold: float = Field(
        0.25, ge=0.0, le=1.0, description="Detection threshold (0.25=sensitive, 0.50=strict)"
    )


class BatchScanRequest(BaseModel):
    prompts: list[str] = Field(..., min_length=1, max_length=100)
    threshold: float = Field(0.25, ge=0.0, le=1.0)


class ScanResponse(BaseModel):
    is_injection: bool
    confidence: float
    reasons: list[str]
    rule_hits: list[str]


class BatchScanResponse(BaseModel):
    results: list[ScanResponse]
    summary: dict


@app.get("/health")
async def health():
    return {"status": "ok", "version": __version__}


@app.post("/scan", response_model=ScanResponse)
async def scan_prompt(req: ScanRequest):
    """Scan a single prompt for injection attacks."""
    result = detect(req.prompt)
    return ScanResponse(**result.to_dict())


@app.post("/scan/batch", response_model=BatchScanResponse)
async def scan_batch(req: BatchScanRequest):
    """Scan multiple prompts for injection attacks."""
    results = detect_batch(req.prompts)
    injection_count = sum(1 for r in results if r.is_injection)
    return BatchScanResponse(
        results=[ScanResponse(**r.to_dict()) for r in results],
        summary={
            "total": len(results),
            "injections_detected": injection_count,
            "safe": len(results) - injection_count,
        },
    )


def main():
    """Entry point for `llm-prompt-guard` CLI command."""
    import uvicorn

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    uvicorn.run(app, host="127.0.0.1", port=port)


if __name__ == "__main__":
    main()
