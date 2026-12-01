# ruff: noqa
"""Credentials in a log."""


def refused(log, scope, token):
    log.info("refused headers=%s", headers_of(scope, b"authorization"))
    log.warning("bad token %s", token)


def written(self, event):
    self._deps.log.info("event %s", event)
