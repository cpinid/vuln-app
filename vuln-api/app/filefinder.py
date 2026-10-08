from pathlib import Path

MIGRATION_FILE = Path(__file__).resolve().parent.parent.parent / "migrations" / "20-post-schema.sql"

print("Hello world")
print(MIGRATION_FILE)
