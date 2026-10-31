# Orange: services and persistence

1. Create an in-memory SQLite database with a small scans table.
2. Store a filename, hash, and timestamp with a parameterized SQL query.
3. Read all scans and look up one by its ID.
4. Separate database functions from API routes.
5. Test found and missing records using a fresh database for each test.
6. Write a fake reputation function and mock it in one service test.

Read selected functions in `backend/services/database_service.py` and
`backend/services/hash_reputation_service.py` as references.
The actual project uses sqlite3 directly, not an ORM.

Keep the exercise database independent from the application's database.
