"""Upload handler that stops oversized uploads while they are still arriving."""

from django.conf import settings
from django.core.files.uploadhandler import FileUploadHandler, StopUpload


class SizeLimitUploadHandler(FileUploadHandler):
    """Refuse any file larger than EVIDENCE_MAX_UPLOAD_BYTES without storing it.

    The rest of the upload is read and discarded; the view then reports the problem
    using ``request.upload_too_large``.
    """

    def receive_data_chunk(self, raw_data, start):
        if start + len(raw_data) > settings.EVIDENCE_MAX_UPLOAD_BYTES:
            self.request.upload_too_large = True
            raise StopUpload(connection_reset=False)
        return raw_data

    def file_complete(self, file_size):
        return None


def upload_was_too_large(request, limit_bytes=None) -> bool:
    """True when the upload handler stopped the upload, or when no file arrived
    although the declared request body is larger than the limit."""
    if getattr(request, "upload_too_large", False):
        return True
    limit = limit_bytes if limit_bytes is not None else settings.EVIDENCE_MAX_UPLOAD_BYTES
    try:
        declared = int(request.META.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        declared = 0
    return declared > limit and not request.FILES
