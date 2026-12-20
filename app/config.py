"""All settings in one place, read from the .env file."""
import os

from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production")
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
MONGODB_DB_NAME = os.getenv("MONGODB_DB_NAME", "rudraveksh")

ACCESS_TOKEN_MINUTES = 60 * 24 * 7  # login stays valid for 7 days

OTP_LENGTH = 6
OTP_VALID_MINUTES = 10  # code expires after this
OTP_RESEND_SECONDS = 30  # wait before asking for another code
OTP_MAX_ATTEMPTS = 5  # wrong guesses allowed per code

RESEND_API_KEY = os.getenv("RESEND_API_KEY", "")
RESEND_FROM = os.getenv("RESEND_FROM", "RUDRAVEKSH <noreply@sbpriyanshu.com>")

MAX_APK_MB = int(os.getenv("MAX_APK_MB", "100"))
MAX_APK_BYTES = int(os.getenv("MAX_APK_BYTES", str(MAX_APK_MB * 1024 * 1024)))




