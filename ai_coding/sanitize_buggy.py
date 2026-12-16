"""AI-generated first version of the delimiter sanitizer (original app.py logic)."""
import re

def sanitize_untrusted_text(text: str) -> str:
    return re.sub(r"</?UNTRUSTED_EMAIL_DATA>", "[ESCAPED_DELIMITER_TAG]",
                  str(text or ""), flags=re.IGNORECASE)
