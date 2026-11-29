@app.get("/documents/{document_id}/download")
def download_document(document_id: int, user=Depends(current_user), db=Depends(get_db)):
    # ruleid: docvault-route-missing-access-check
    document = get_document(db, document_id)
    return FileResponse(document.stored_path)


@app.get("/documents/{document_id}")
def document_detail(document_id: int, user=Depends(current_user), db=Depends(get_db)):
    # ok: docvault-route-missing-access-check
    document = get_document(db, document_id)
    if not can_read(db, document, user):
        raise HTTPException(status_code=403)
    return render(document)


@app.get("/documents/{document_id}/preview")
def preview_document(document_id: int, user=Depends(current_user), db=Depends(get_db)):
    # ok: docvault-route-missing-access-check
    document = get_readable_document(db, document_id, user)
    return document


def get_readable_document(db, document_id, user):
    # ok: docvault-route-missing-access-check
    document = get_document(db, document_id)
    if not can_read(db, document, user):
        raise HTTPException(status_code=403)
    return document
