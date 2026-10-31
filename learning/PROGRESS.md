# Learning progress

Mark a task when you can explain your solution and change it yourself.

## Green: foundations

- [ ] Explain `str`, `int`, `bool`, and `bytes` annotations.
- [ ] Explain `list[str]`, `dict[str, str]`, and `str | None`.
- [ ] Explain that ordinary Python annotations do not enforce runtime types.
- [ ] Complete `practice/01_python_types.py`.
- [ ] Create a Pydantic model and demonstrate a validation failure.
- [ ] Complete `practice/02_pydantic_models.py`.
- [ ] Build GET routes and a POST route in `practice/main.py`.
- [ ] Calculate SHA-256 for harmless text using `hashlib`.

## Yellow: requests and tests

- [ ] Receive one text file with `UploadFile`.
- [ ] Return a nested response model.
- [ ] Reject an empty file with `HTTPException`.
- [ ] Write one success test and one failure test.

## Orange: persistence and services

- [ ] Insert and retrieve a scan in an in-memory SQLite database.
- [ ] Split a route from its service function.
- [ ] Replace a provider function with a mock in a test.

## Red: understand advanced code

- [ ] Trace provider lookup, normalization, and cache behavior.
- [ ] Explain why a missing reputation match does not prove safety.
- [ ] Explain one verdict test and one PDF report flow.

## Notes

For each session record: topic, what I built, what failed, what I learned,
and the next small task. File length and completion percentages are not skill
measurements; being able to explain and test a change is more useful.
