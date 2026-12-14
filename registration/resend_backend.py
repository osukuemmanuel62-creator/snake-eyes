import os
import requests

from django.core.mail.backends.base import BaseEmailBackend
from django.core.exceptions import ImproperlyConfigured


class ResendEmailBackend(BaseEmailBackend):
    def send_messages(self, email_messages):
        if not email_messages:
            return 0

        api_key = os.environ.get("RESEND_API_KEY", "")
        from_email = os.environ.get("DEFAULT_FROM_EMAIL", "")

        if not api_key or not from_email:
            raise ImproperlyConfigured(
                "RESEND_API_KEY and DEFAULT_FROM_EMAIL must be configured."
            )

        sent = 0

        for message in email_messages:
            payload = {
                "from": from_email,
                "to": list(message.recipients()),
                "subject": message.subject,
                "text": message.body,
            }

            response = requests.post(
                "https://api.resend.com/emails",
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=15,
            )
            response.raise_for_status()
            sent += 1

        return sent