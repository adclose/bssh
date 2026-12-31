#!/usr/bin/env python3
"""Turns a review into a comment that notifies nobody: review-comment.py HEADING REVIEW > comment.

An "@" outside code is followed by an empty HTML comment, which stops GitHub treating it as a
mention. Code spans and fenced blocks are left alone, since GitHub ignores mentions there and the
comment would show up as text.
"""
import re
import sys

LIMIT = 60000
FENCE = re.compile(r" {0,3}(`{3,}(?=[^`]*$)|~{3,})")
SPAN = re.compile(r"(?<![\\`])(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def plain(text):
    return text.replace("@", "@<!-- -->")


def line_outside_fence(line):
    out, at = [], 0
    for m in SPAN.finditer(line):
        out += [plain(line[at:m.start()]), m.group(0)]
        at = m.end()
    return "".join(out) + plain(line[at:])


def neutralize(text):
    out, fence = [], None
    for line in text.split("\n"):
        m = FENCE.match(line)
        if fence is None:
            if m:
                fence = m.group(1)
                out.append(plain(line))
            else:
                out.append(line_outside_fence(line))
        else:
            out.append(line)
            # Closed by the same character, at least as long, with nothing after it.
            if m and m.group(1).startswith(fence) and not line[m.end():].strip():
                fence = None
    return "\n".join(out)


if __name__ == "__main__":
    heading, path = sys.argv[1], sys.argv[2]
    with open(path, encoding="utf-8", errors="replace") as f:
        body = "\n".join(x for x in f.read().split("\n") if not x.startswith("REVIEW-COMPLETE"))
    sys.stdout.write(f"_{heading}_\n\n{neutralize(body)[:LIMIT]}\n")
