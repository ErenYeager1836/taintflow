"""Helpers that look harmless on their own: the bug is only visible across files."""
import os

REPORT_DIR = "/srv/reports"


def report_path(name):
    return os.path.join(REPORT_DIR, name)


def read_report(name):
    with open(report_path(name)) as fh:
        return fh.read()


def read_report_safe(name):
    with open(report_path(os.path.basename(name))) as fh:
        return fh.read()
