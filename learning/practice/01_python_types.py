"""Your first practice file. Write solutions below the task comments.

Reference: https://fastapi.tiangolo.com/python-types/
Project connection: backend/services/hash_service.py and schemas/scan_schema.py.
Type hints document expectations; ordinary Python does not enforce them.
"""

# TASK 1: Create annotated variables:
# file_name (str), file_size (int), scan_completed (bool), file_content (bytes).
# Use harmless example values and print each value and its type.


# TASK 2: Write describe_file(name: str, size: int) -> str.
# Example: describe_file("notes.txt", 12) returns "notes.txt: 12 bytes".
# Call it and print the result.


# TASK 3: Create findings: list[str] with two invented findings.
# Create hashes: dict[str, str] with a "sha256" key and a dummy value.
# Print one list element and one dictionary value.


# TASK 4: Write get_source_label(source: str | None) -> str.
# Return "No source" when source is None; otherwise return source.
# Try it with None, "Example Provider", and "" (an empty string).
# Decide whether the empty string should be preserved and explain why.


# TASK 5: Add assert statements for the functions you wrote.
# Change an expected result temporarily to see an assertion fail, then fix it.
