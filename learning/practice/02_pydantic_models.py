"""Practise schemas after finishing the Python type exercises.

Project connection: backend/schemas/scan_schema.py.
Write the model yourself before looking at learning/green_tier/schemas.py.
"""

# TASK 1: Import BaseModel and ValidationError from pydantic.
# Define HashResult with three string fields: md5, sha1, sha256.


# TASK 2: Construct HashResult using invented string values.
# Print the object and its model_dump() result.
# These field types alone do not validate digest length or hexadecimal content.


# TASK 3: Omit sha256 when creating another instance.
# Catch ValidationError and print the error. Explain why it failed.


# TASK 4: Define a ScanSummary model with file_name: str and hashes: HashResult.
# Instantiate it using your previous HashResult object.


# TASK 5: Add a findings field using Field(default_factory=list).
# Create two summaries, append a finding to one, and check the other is unchanged.
