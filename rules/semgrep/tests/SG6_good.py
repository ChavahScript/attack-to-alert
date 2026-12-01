# ruff: noqa
"""Places and numbers in a log."""


def refused(self, call, route, status):
    self._deps.log.info("refused request=%s route=%s status=%d", call.request_id, route, status)
    self._deps.log.error("a token was refused")
