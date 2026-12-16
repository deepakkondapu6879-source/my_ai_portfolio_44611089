"""Fixed sanitizer: also catches spaced, newline and dashed delimiter variants."""
import re

PATTERN = re.compile(r"<\s*/?\s*UNTRUSTED[\s_\-]*EMAIL[\s_\-]*DATA\s*/?\s*>", re.IGNORECASE)

def sanitize_untrusted_text(text: str) -> str:
    return PATTERN.sub("[ESCAPED_DELIMITER_TAG]", str(text or ""))
