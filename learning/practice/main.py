"""Build your own small FastAPI app here.

Use learning/README.md for the run command. Complete tasks 1 and 2 before running.
"""

# TASK 1: Import FastAPI and create app = FastAPI(...).

# TASK 2: Add GET / returning a message dictionary.

# TASK 3: Add GET /health returning {"status": "ok"}.
# This exercise only checks the API; do not claim to check a database.

# TASK 4: Define a Pydantic request model with a text: str field.
# Add POST /hash, encode text as UTF-8, and calculate SHA-256 with hashlib.
# Return the hash and byte count. Try non-ASCII text too.

# TASK 5: Define a response model and use it on POST /hash.
# Try a request with the text field missing in /docs.
