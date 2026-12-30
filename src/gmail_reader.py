import base64
import re
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

ROOT = Path(__file__).resolve().parent.parent
TOKEN_PATH = ROOT / "token.json"
SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]


def get_gmail_service():
    creds = None
    if TOKEN_PATH.exists():
        creds = Credentials.from_authorized_user_file(str(TOKEN_PATH), SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
            TOKEN_PATH.write_text(creds.to_json())
        else:
            raise RuntimeError("No valid token.json. Run src/test_gmail_auth.py first.")
    return build("gmail", "v1", credentials=creds)


def _extract_body(payload):
    """Recursively extract plain text body from Gmail payload."""
    parts = payload.get("parts", [])
    if not parts:
        data = payload.get("body", {}).get("data")
        if data:
            return base64.urlsafe_b64decode(data + "==").decode("utf-8", errors="ignore")
        return ""
    text = ""
    for part in parts:
        mime = part.get("mimeType", "")
        if mime == "text/plain":
            data = part.get("body", {}).get("data")
            if data:
                text += base64.urlsafe_b64decode(data + "==").decode("utf-8", errors="ignore")
        elif mime.startswith("multipart/"):
            text += _extract_body(part)
    return text


def _get_header(headers, name):
    for h in headers:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


def parse_email(full_msg):
    payload = full_msg.get("payload", {})
    headers = payload.get("headers", [])
    body = _extract_body(payload)
    links = re.findall(r"https?://[^\s<>\"']+", body)
    return {
        "id": full_msg.get("id"),
        "sender": _get_header(headers, "From"),
        "subject": _get_header(headers, "Subject"),
        "date": _get_header(headers, "Date"),
        "body": body.strip(),
        "links": links,
        "snippet": full_msg.get("snippet", ""),
    }


def fetch_recent_emails(max_results=20, query="is:unread"):
    service = get_gmail_service()
    results = (
        service.users()
        .messages()
        .list(userId="me", maxResults=max_results, q=query)
        .execute()
    )
    messages = results.get("messages", [])
    emails = []
    for msg in messages:
        full = (
            service.users()
            .messages()
            .get(userId="me", id=msg["id"], format="full")
            .execute()
        )
        emails.append(parse_email(full))
    return emails


if __name__ == "__main__":
    emails = fetch_recent_emails(max_results=5, query="is:unread")
    print(f"Fetched {len(emails)} emails")
    for e in emails:
        print("-" * 40)
        print("From:", e["sender"])
        print("Subject:", e["subject"])
        print("Links:", len(e["links"]))
        print("Body preview:", e["body"][:120].replace("\n", " "))