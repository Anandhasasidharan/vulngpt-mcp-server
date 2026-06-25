import os

PORT = int(os.getenv("PORT", 8000))
HOST = os.getenv("HOST", "0.0.0.0")

API_KEY = os.getenv("VULNGPT_API_KEY", "")

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
MAX_FILE_SIZE = 1024 * 1024
SCAN_TIMEOUT = 60
