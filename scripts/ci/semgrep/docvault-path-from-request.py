@app.post("/documents")
def upload_document(title: str = Form(...), file: UploadFile = File(...)):
    # ruleid: docvault-path-from-request
    path = os.path.join(STORAGE_DIR, file.filename or "upload")
    # ok: docvault-path-from-request
    safe_path = os.path.join(STORAGE_DIR, uuid.uuid4().hex)
    return path, safe_path


@app.get("/preview")
def preview_document(file: str):
    # ruleid: docvault-path-from-request
    path = os.path.join(STORAGE_DIR, file)
    return path


@app.get("/documents/{document_id}/preview")
def preview_by_id(document_id: int):
    # ok: docvault-path-from-request
    path = os.path.join(STORAGE_DIR, str(document_id))
    return path
