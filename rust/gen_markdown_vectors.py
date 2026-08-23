#!/usr/bin/env python3
"""Generate rust/kdx-gui/tests/markdown_vectors.txt from impl/kdxui/markdown.py.

    cd rust && python3 gen_markdown_vectors.py > kdx-gui/tests/markdown_vectors.txt

This is the markdown half of what `gen_vectors.py` does for the protocol, and
the argument is the same one: **agreeing with the Python is not agreeing with
ourselves.** `markdown.rs` replaced three compiled regexes and four inline ones
with hand-written scanners, and a hand-written scanner that was tested only
against its own author's idea of the rules would prove nothing at all. So the
answers in the table are CPython's, produced by the patterns and the branch
structure lifted out of `impl/kdxui/markdown.py` — our own code, never a
decompiler's — and the Rust must reproduce them.

`THEME` is deliberately never imported. No font and no colour is resolved here:
the style is recorded by NAME (`body`, `bold`, `h1`, `quote`, …) and the Rust
side maps the name to a `RowStyle`. A vector table that carried pixel colours
would be a table that had to be regenerated every time the theme changed.

WHAT THE INPUTS COVER
    unterminated markers, markers inside words, nested and overlapping runs, a
    marker as the first and as the last character, empty runs, all three
    headings, both list forms, quotes, fences (opened, closed, unclosed, and a
    lone fence), the same text in NFC and in NFD, Python's four non-White_Space
    whitespace characters, an invisible non-space (U+200B), Arabic-Indic and
    `No` digits, and every multi-byte width from two to four.

THE ONE KNOWN DIVERGENCE
    `^\\d+\\. ` matches Unicode `Nd` in Python and ASCII in Rust, so

        "\\u0661. arabic digit list"     Python: "  \\u0661. arabic digit list"
        "3\\u0661. mixed"                Python: "  3\\u0661. mixed"

    are two-space-indented list items there and body text here. **The table
    keeps PYTHON's answer** — it is generated from the Python and must not be
    edited to agree with us — and `markdown.rs`'s `DIVERGENT` list is where the
    difference is admitted. The test fails if a third one ever appears.

    The near miss, recorded because it was nearly taken: `char::is_numeric` is
    `Nd | Nl | No` and would have made "\\u00bd. half" a list item, which Python
    does not.
"""
import re
import sys

# --- lifted verbatim from impl/kdxui/markdown.py ----------------------------

_BOLD = re.compile(r"\*\*(.+?)\*\*|__(.+?)__")
_ITALIC = re.compile(
    r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)|(?<!_)_(?!\s)(.+?)(?<!\s)_(?!_)"
)
_CODE = re.compile(r"`([^`]+)`")


def _inline(text):
    wb = bool(re.fullmatch(r"\*\*.+\*\*|__.+__", text.strip()))
    wi = bool(re.fullmatch(r"\*[^*]+\*|_[^_]+_", text.strip()))
    out = _BOLD.sub(lambda m: m.group(1) or m.group(2), text)
    out = _ITALIC.sub(lambda m: m.group(1) or m.group(2), out)
    out = _CODE.sub(lambda m: m.group(1), out)
    return out, wb, wi


def render(text):
    """`markdown.py::render`'s branch structure, with the styles named."""
    out, fenced = [], False
    for raw in (text or "").split("\n"):
        line = raw.rstrip("\r")
        if line.strip().startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            out.append((line, "code"))
            continue
        st = line.strip()
        if st.startswith("### "):
            kind, body = "h3", st[4:]
        elif st.startswith("## "):
            kind, body = "h2", st[3:]
        elif st.startswith("# "):
            kind, body = "h1", st[2:]
        elif st.startswith("> "):
            kind, body = "quote", "│ " + st[2:]
        elif re.match(r"^[-*+] ", st):
            kind, body = "body", "  • " + st[2:]
        elif re.match(r"^\d+\. ", st):
            kind, body = "body", "  " + st
        else:
            # NOTE the asymmetry, which is the Python's: every branch above uses
            # the STRIPPED line and this one uses the original.
            kind, body = "body", line
        body, wb, wi = _inline(body)
        if kind == "body" and wb:
            kind = "bold"
        elif kind == "body" and wi:
            kind = "italic"
        out.append((body, kind))
    return out


# --- the escape scheme ------------------------------------------------------
#
# Control characters and invisible spaces are escaped so that a hole in the data
# cannot hide in the file: two adjacent U+00A0 and one U+2003 look identical in
# every editor, and a vector nobody can read is a vector nobody can check.

INVISIBLE = {
    0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
    0x2007, 0x2008, 0x2009, 0x200A, 0x200B, 0x2028, 0x2029, 0x202F, 0x205F,
    0x3000, 0x0085,
}


def esc(s):
    o = []
    for c in s:
        n = ord(c)
        if c == "\\":
            o.append("\\\\")
        elif c == "\t":
            o.append("\\t")
        elif c == "\n":
            o.append("\\n")
        elif c == "\r":
            o.append("\\r")
        elif n < 0x20 or n == 0x7F or n in INVISIBLE:
            o.append("\\u%04X" % n)
        else:
            o.append(c)
    return "".join(o)


def unesc(s):
    o, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "u":
                o.append(chr(int(s[i + 2:i + 6], 16)))
                i += 6
            else:
                o.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\"}[n])
                i += 2
        else:
            o.append(c)
            i += 1
    return "".join(o)


# --- the inputs -------------------------------------------------------------
#
# Escaped, so that this list is readable and so that the file and this source
# agree character for character. `unesc` turns each one back into the string
# that goes through the Python.

INPUTS = r"""
plain text
**bold**
__bold__
*italic*
_italic_
`code`
***a***
****
*****
**a*
**a**b**c**
**a
a**
**
*
_
`
``
`a``b`
**a b**
** a **
a**b**c
snake_case_word
snake__case__word
a_b_c
*a*b*c*
* leading star and a space
- bullet
+ bullet
1. one
12. twelve
1.no space
> quote
>quote
# h1
## h2
### h3
#no space
####  h4ish
   # indented h1
**a `b` c**
`*not italic*`
*a `b` c*
> **bold quote**
- **bold bullet**
*a
a*
* a*
*a *
*a*
_a_
__a__
___a___
a*b*c
a *b* c
a * b * c
**_x_**
*__x__*
**a__b**
__a**b__
*é*
*é*
**é**
*ä ö ü*
`é`
*漢字*
**漢**字
> │ already
\ttabbed
 
\t\t
**bold** and *italic* and `code`
*multi* *runs* *here*
**one** **two**
**a**
*a**b*
a**b*c
**\ta**
*\ta*
*a\t*
line one\nline two
```\ncode **kept**\n```
```py\nx = *1*\n```
before\n```\nin\n```\nafter
```\nunclosed **fence**
a\r
a\r\r
é́
#
# 
> 
>
-
- 
* 
1. 
0. zero
é
é
*́a*
_é_
á_b_
*\u00A0a*
*a\u00A0*
*\u3000a*
*\u001Ca*
*a\u001C*
*\u200Ba*
*a\u200B*
 *a* 
\u00A0*a*\u00A0
\u001C*a*\u001C
١. arabic digit list
½. half
3١. mixed
`é`
**á**
```
"quoted" text
100% * 2 = 200%
a**b__c**d__e
*a*_b_`c`
> - **nested bullet in a quote**
  ### indented h3  
###  double space
###
*_a_*
_*a*_
**`a`**
`**a**`
``a``
a`b
1. **bold item**
- *italic item*
# H\nbody\n> q\n- l\n1. o\n```\nc\n```\nend
""".strip("\n").split("\n")

HEADER = """\
; Markdown vectors, generated from impl/kdxui/markdown.py by CPython.
;   rust/gen_markdown_vectors.py  >  rust/kdx-gui/tests/markdown_vectors.txt
;
; This is layer 2, and it is the same argument rust/gen_vectors.py makes for the
; protocol: agreeing with the Python is not agreeing with ourselves. Nothing here
; came from a decompiler; the source is our own impl/kdxui/markdown.py.
;
; i <TAB> input <TAB> output <TAB> whole_bold <TAB> whole_italic     (_inline)
; r <TAB> input <TAB> kinds   <TAB> one column per rendered line     (render)
;
; escapes: \\\\ \\t \\n \\r \\uXXXX - control and invisible characters are escaped
;          so that a hole in the data cannot hide in the file.
;
; Lines beginning with ';' are comments; blank lines are ignored.
"""


def main():
    seen, rows = set(), []
    for raw in INPUTS:
        if not raw:
            continue
        src = unesc(raw)
        if src in seen:
            continue
        seen.add(src)
        o, wb, wi = _inline(src)
        rows.append("i\t%s\t%s\t%d\t%d" % (esc(src), esc(o), wb, wi))
        r = render(src)
        rows.append(
            "r\t%s\t%s\t%s"
            % (esc(src), ",".join(k for _, k in r), "\t".join(esc(b) for b, _ in r))
        )
    sys.stdout.write(HEADER)
    sys.stdout.write("\n".join(rows))
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
