"""
PDF report generation for completed scans.
"""
from typing import List, Optional
import os
import re
import tempfile

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from app.routers.auth import get_optional_user
from app.routers.scan import get_scan_by_id, user_can_access_scan

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _cleanup_temp_file(path: str):
    try:
        if path and os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass


@router.get("/{scan_id}/pdf")
def download_pdf_report(
    scan_id: str,
    background_tasks: BackgroundTasks,
    current_user: Optional[dict] = Depends(get_optional_user),
):
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if not user_can_access_scan(scan, current_user):
        raise HTTPException(status_code=403, detail="Not authorized to export this report.")

    from app.utils.report_generator import generate_scan_pdf

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    tmp.close()

    try:
        generate_scan_pdf(scan, output_path=tmp.name)
    except Exception:
        _cleanup_temp_file(tmp.name)
        raise

    background_tasks.add_task(_cleanup_temp_file, tmp.name)

    app_raw = (scan.get("app_name") or "app").replace(" ", "_")
    app_name_safe = re.sub(r"[^a-zA-Z0-9_\-]", "", app_raw).lower() or "app"
    clean_sid = re.sub(r"[^a-zA-Z0-9_\-]", "", scan_id)[:8] or "scan"
    return FileResponse(tmp.name, media_type="application/pdf", filename=f"AppShield_Report_{app_name_safe}_{clean_sid}.pdf")


class BatchReportRequest(BaseModel):
    scan_ids: List[str]
    title: Optional[str] = "AppShield AI — Combined Batch Scan Report"


@router.post("/batch/pdf")
def download_batch_pdf_report(
    req: BatchReportRequest,
    background_tasks: BackgroundTasks,
    current_user: Optional[dict] = Depends(get_optional_user),
):
    if not req.scan_ids:
        raise HTTPException(status_code=400, detail="No scan IDs provided.")
    if len(req.scan_ids) > 50:
        raise HTTPException(status_code=400, detail="Batch PDF reports are capped at 50 scans per request.")

    scans_data = []
    for sid in req.scan_ids:
        sc = get_scan_by_id(sid)
        if sc and user_can_access_scan(sc, current_user):
            scans_data.append(sc)

    if not scans_data:
        raise HTTPException(status_code=404, detail="No accessible scans found for the given IDs.")

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    tmp.close()

    from app.utils.report_generator import generate_batch_pdf
    try:
        generate_batch_pdf(scans_data, output_path=tmp.name, title=req.title)
    except Exception:
        _cleanup_temp_file(tmp.name)
        raise

    background_tasks.add_task(_cleanup_temp_file, tmp.name)
    return FileResponse(tmp.name, media_type="application/pdf", filename="AppShield_Batch_Scan_Report.pdf")

