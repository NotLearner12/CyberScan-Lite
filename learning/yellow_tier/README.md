# Yellow: uploads and tests

Start after your practice API works. Write your implementation in this folder
or extend `../practice/main.py`.

1. Accept one harmless `.txt` file using `UploadFile`.
2. Read at most 1025 bytes; reject more than 1024 bytes for this small exercise.
3. Reject an empty file and explain the chosen HTTP status code.
4. Calculate SHA-256 and return filename, byte count, and hash.
5. Close the upload even when validation fails.
6. Write tests for success, an empty upload, and an oversized upload.

Read small relevant parts of `backend/services/scan_service.py` and
`backend/tests/test_scan_service.py` after your first attempt.
Use the FastAPI Testing guide for HTTP-level tests. The existing project tests
also demonstrate directly calling functions and mocking dependencies.

Do not connect reputation providers yet; hashing is enough for this exercise.
