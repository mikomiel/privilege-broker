"""The redirect rule of every outbound call that carries a credential."""

from __future__ import annotations

import urllib.request


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    """Keep every request and its credentials at its configured endpoint."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Returning None makes urllib raise HTTPError without opening newurl.
        return None
