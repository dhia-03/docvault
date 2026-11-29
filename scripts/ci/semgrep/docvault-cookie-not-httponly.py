# ruleid: docvault-cookie-not-httponly
response.set_cookie(SESSION_COOKIE, token, httponly=False, samesite="lax")
# ok: docvault-cookie-not-httponly
response.set_cookie(SESSION_COOKIE, token, httponly=True, secure=True, samesite="lax")
