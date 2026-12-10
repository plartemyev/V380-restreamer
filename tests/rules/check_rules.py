#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Power-of-Ten rule gate (PLAN.md section 16.1).

Decides from the source text every rule that can be decided from it and
prints each violation as ``path:line: rule N: ...``. The reviewed
exceptions are the tables of PLAN.md section 16.1, which this script
reads; a row that no longer exempts anything fails the gate as stale.

  rule 1  goto, setjmp/longjmp, recursion (a cycle in the call graph)
  rule 2  ``for (;;)`` or ``while (1)``: no bound shows in the header
  rule 3  a heap entry point called outside the allocation table
  rule 4  a function longer than 60 lines of code
  rule 5  fewer than two ``V380_ASSERT`` per function on average
  rule 6  a mutable file-scope object outside the object table
  rule 7  a call statement that discards the result of a callee that is
          not known to return void
  rule 8  a missing include guard, a conditional outside its table,
          another function-like macro, token pasting, stringizing outside
          ``V380_ASSERT``, a variadic or recursive macro, ``#undef``,
          ``#pragma``
  rule 9  two adjacent ``*`` (but ``argv`` in ``main`` and
          ``parse_args``), a function-pointer declarator, a pointer
          typedef

Rule 10 is the compiler and analyzer gate. What the text cannot decide
stays with review; PLAN.md section 16.1 lists it.

usage: check_rules.py [--self-test FIXTURE_DIR] | PLAN.md DIR [DIR ...]
"""

import bisect
import os
import re
import sys
from collections import namedtuple

MAX_FUNCTION_LINES = 60
MIN_ASSERTIONS_PER_FUNCTION = 2.0

# Rule 1.
JUMPS = frozenset(('goto', 'setjmp', 'longjmp'))

# Rule 3: heap entry points of the C library, POSIX and libcrypto.
HEAP_CALLS = frozenset((
    'malloc', 'calloc', 'realloc', 'reallocarray', 'free', 'strdup',
    'strndup', 'asprintf', 'vasprintf', 'getline', 'getdelim', 'alloca',
    'fopen', 'fdopen', 'freopen', 'fclose', 'opendir', 'closedir',
    'OPENSSL_malloc', 'OPENSSL_zalloc', 'OPENSSL_realloc', 'OPENSSL_free',
    'CRYPTO_malloc', 'CRYPTO_zalloc', 'CRYPTO_realloc', 'CRYPTO_free',
    'EVP_CIPHER_CTX_new', 'EVP_CIPHER_CTX_free', 'EVP_MD_CTX_new',
    'EVP_MD_CTX_free', 'BIO_new', 'BIO_free', 'SSL_CTX_new', 'SSL_CTX_free',
))

# Rule 7: external callees that return void. Every other callee counts as
# returning a value, so a new one fails the gate until it is listed here
# (after checking its manual) or its call is cast to void.
EXTERNAL_VOID = frozenset((
    'free', 'explicit_bzero', 'memset_explicit', 'flockfile', 'funlockfile',
    'EVP_CIPHER_CTX_free', 'EVP_MD_CTX_free', 'va_start', 'va_end', 'va_copy',
))

# Rule 8: the reviewed function-like macros.
FUNCTION_MACROS = frozenset(('V380_ASSERT', 'V380_PRINTF_FMT'))

# Rule 9: the functions that may take the argv chain.
ARGV_FUNCTIONS = frozenset(('main', 'parse_args'))

QUALIFIERS = frozenset((
    'const', 'volatile', 'restrict', '_Atomic', '__restrict',
    '__restrict__', '__const', '__volatile__',
))

STORAGE = frozenset((
    'static', 'extern', 'register', 'auto', '_Thread_local', 'constexpr',
))

KEYWORDS = frozenset((
    'auto break case char const continue default do double else enum '
    'extern float for goto if inline int long register restrict return '
    'short signed sizeof static struct switch typedef union unsigned void '
    'volatile while _Alignas _Alignof _Atomic _BitInt _Bool _Complex '
    '_Generic _Imaginary _Noreturn _Static_assert _Thread_local alignas '
    'alignof bool constexpr false nullptr static_assert thread_local true '
    'typeof typeof_unqual'
).split())

TOKEN_RE = re.compile(
    r"""
      (?P<comment>/\*.*?\*/|//[^\n]*)
    | (?P<dir>\#(?:\\\n|[^\n])*)
    | (?P<ws>\s+|\\\n)
    | (?P<str>[uUL]?"(?:\\.|[^"\\\n])*")
    | (?P<chr>[uUL]?'(?:\\.|[^'\\\n])+')
    | (?P<id>[A-Za-z_]\w*)
    | (?P<num>\.?\d(?:[\w.]|[eEpP][+-])*)
    | (?P<punct>\.\.\.|<<=|>>=|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||##|
                [-+*/%&|^~!<>=?:;,.(){}\[\]\\#])
    | (?P<other>.)
    """,
    re.S | re.M | re.X,
)

# A plan row: an optional count, then a code span; a location code span.
ROW_RE = re.compile(r'^(?:(\d+)\s*×\s*)?`([^`]+)`')
SPAN_RE = re.compile(r'`([^`]+)`')
MARKER_RE = re.compile(r'X(\d+)(?=\s|$)')

# What the fixture count proves: V380_ASSERT uses and function
# definitions under tests/rules/fixtures, counted by hand.
FIXTURE_COUNTS = (3, 16)

Token = namedtuple('Token', ('kind', 'text', 'line'))
Func = namedtuple('Func', ('name', 'start', 'brace', 'end', 'line',
                           'end_line', 'lines', 'void'))
Finding = namedtuple('Finding', ('rule', 'path', 'line', 'text'))

# First cell of a section 16.1 table -> the allowlist it feeds.
TABLES = {
    'Directive': 'directives',
    'Function': 'allocation',
    'Object': 'objects',
}


class GateError(Exception):
    """The gate cannot read its input; that is not a violation."""


def tokenize(text):
    """Comment-free tokens; each preprocessor directive is one token."""
    newlines = [m.start() for m in re.finditer('\n', text)]
    tokens = []
    for m in TOKEN_RE.finditer(text):
        if m.lastgroup not in ('ws', 'comment', 'other'):
            tokens.append(Token(m.lastgroup, m.group(),
                                bisect.bisect_right(newlines, m.start()) + 1))
    return tokens


def link(tokens):
    """For every bracket, the index of its partner (0 when unbalanced)."""
    match = [0] * len(tokens)
    stack = []
    for i, tok in enumerate(tokens):
        if tok.text in '([{':
            stack.append(i)
        elif (tok.text in ')]}') and stack:
            opener = stack.pop()
            match[opener] = i
            match[i] = opener
    return match


def directive(tok):
    """'#if defined(X)' becomes ('if', 'defined(X)')."""
    words = tok.text.replace('\\\n', ' ').split()
    return words[0][1:], ' '.join(words[1:])


def code_lines(tokens, start, end):
    """Lines from tokens[start] to tokens[end] that carry code."""
    lines, last = 0, 0
    for tok in tokens[start:end + 1]:
        if tok.line != last:
            lines += 1
            last = tok.line
    return lines


def returns_void(tokens, match, start):
    """Whether the definition signing at tokens[start] returns nothing."""
    i = start
    while tokens[i].text in ('static', 'inline', 'extern', '_Noreturn'):
        i += 1
    if tokens[i].text in ('[', '__attribute__'):
        i = match[i + (tokens[i].text == '__attribute__')] + 1
    return (tokens[i].text == 'void') and (tokens[i + 1].text != '*')


def calls(tokens, low, high):
    """(index, callee) of every call between tokens[low] and tokens[high]."""
    for i in range(low, high):
        tok = tokens[i]
        if (tok.kind == 'id') and (tok.text not in KEYWORDS) and (
                i + 1 < len(tokens)) and (tokens[i + 1].text == '('):
            yield i, tok.text


def declarator(tokens, i, end):
    """The identifier a declaration names: the one before =, , or [."""
    j = i
    while (j < end) and (tokens[j].text not in ('=', ',', '[')):
        j += 1
    return tokens[j - 1].text


def pointer_typedef(tokens, start, end):
    """Whether a typedef declares a pointer: a '*' outside its braces."""
    depth = 0
    for tok in tokens[start:end]:
        if tok.text == '{':
            depth += 1
        elif tok.text == '}':
            depth -= 1
        elif (tok.text == '*') and (depth == 0):
            return True
    return False


def rel(path, root):
    """A path as the plan tables spell it: relative, forward slashes."""
    return os.path.relpath(path, root).replace(os.sep, '/')


class Source:
    """One scanned file: its tokens, definitions and declarations."""

    def __init__(self, path, text):
        self.path = path
        self.tokens = tokenize(text)
        self.match = link(self.tokens)
        self.funcs, self.decls = self.split()
        self.starts = [fn.start for fn in self.funcs]

    def text(self, i):
        return self.tokens[i].text if 0 <= i < len(self.tokens) else ''

    def split(self):
        """Function definitions and the other top-level declarations."""
        tokens, match = self.tokens, self.match
        funcs, decls = [], []
        depth, boundary = 0, -1
        for i, tok in enumerate(tokens):
            if tok.kind == 'dir':
                boundary = i
            elif tok.text == '{':
                if depth == 0:
                    fn = self.function(boundary + 1, i)
                    if fn is not None:
                        funcs.append(fn)
                depth += 1
            elif tok.text == '}':
                depth -= 1
                # A type body or an initializer does not end the
                # declaration; only a function body does.
                if (depth == 0) and funcs and (funcs[-1].end == i):
                    boundary = i
            elif (tok.text == ';') and (depth == 0):
                if i > boundary + 1:
                    decls.append((boundary + 1, i))
                boundary = i
        return funcs, decls

    def function(self, start, brace):
        """The definition whose body opens at tokens[brace], else None."""
        tokens, match = self.tokens, self.match
        head = brace - 1
        if (head < 1) or (tokens[head].text != ')'):
            return None               # a type body or an initializer
        params = match[head]
        if not (start < params < head):
            return None               # not a parameter list
        if any(tok.text == '=' for tok in tokens[start:params]):
            return None               # a compound literal after a cast
        end = match[brace]
        return Func(tokens[params - 1].text, start, brace, end,
                    tokens[start].line, tokens[end].line,
                    code_lines(tokens, start, end),
                    returns_void(tokens, match, start))

    def enclosing(self, index):
        """The function definition holding tokens[index], or None."""
        pos = bisect.bisect_right(self.starts, index) - 1
        if (pos >= 0) and (self.funcs[pos].end >= index):
            return self.funcs[pos]
        return None

    def mutable_objects(self):
        """File-scope objects declared without a leading const."""
        tokens = self.tokens
        out = []
        for start, end in self.decls:
            i = start
            while tokens[i].text in STORAGE:
                i += 1
            if ((tokens[start].text in ('typedef', '_Static_assert')) or (
                    tokens[i].text in ('struct', 'union', 'enum')) and (
                    tokens[end - 1].text == '}') or (
                    tokens[end - 1].text == ')')):
                continue     # a type, a static assertion or a prototype
            if tokens[i].text != 'const':
                out.append((tokens[start].line,
                            declarator(tokens, i, end)))
        return out

    def unconditional_loops(self):
        """Token indexes of loops whose header can never end them."""
        out = []
        for i, tok in enumerate(self.tokens):
            if tok.text not in ('for', 'while'):
                continue
            head = [t.text for t in self.tokens[i + 2:self.match[i + 1]]]
            if (tok.text == 'for') and (head.count(';') == 2) and (
                    head[head.index(';') + 1] == ';'):
                out.append(i)      # for (...;;...)
            elif head in (['1'], ['true']):
                out.append(i)      # while (1); the tail of do {...} too
        return out

    def discarded_calls(self, fn):
        """Call statements of fn that throw their result away."""
        found = []
        self.walk_block(fn.brace, fn.end, found)
        return found

    def walk_block(self, opening, closing, found):
        """Walks the statements directly inside a compound statement."""
        i = opening + 1
        while i < closing:
            text = self.text(i)
            if text == '{':
                nxt = self.match[i] + 1
                self.walk_block(i, self.match[i], found)
            elif text in ('if', 'while', 'switch', 'for'):
                nxt = self.walk_statement(self.match[i + 1] + 1, closing,
                                          found)
            elif text == 'do':
                nxt = self.walk_statement(i + 1, closing, found)
                nxt = self.match[nxt + 1] + 2      # while ( ... ) ;
            elif text == 'else':
                nxt = self.walk_statement(i + 1, closing, found)
            elif text in ('case', 'default'):
                nxt = i
                while (self.text(nxt) != ':') and (nxt < closing):
                    nxt += 1
                nxt += 1
            else:
                nxt = self.walk_simple(i, closing, found)
            if nxt <= i:
                raise GateError(f"{self.path}:{self.tokens[i].line}: "
                                "unbalanced statement")
            i = nxt

    def walk_statement(self, i, limit, found):
        """Walks the one statement starting at i; returns the index after."""
        text = self.text(i)
        if text == '{':
            self.walk_block(i, self.match[i], found)
            return self.match[i] + 1
        if text in ('if', 'while', 'switch', 'for'):
            i = self.walk_statement(self.match[i + 1] + 1, limit, found)
            if self.text(i) == 'else':
                i = self.walk_statement(i + 1, limit, found)
            return i
        if text == 'do':
            i = self.walk_statement(i + 1, limit, found)
            return self.match[i + 1] + 2
        return self.walk_simple(i, limit, found)

    def walk_simple(self, i, limit, found):
        """A statement up to its ';'; a lone call there discards."""
        end = i
        while (end < limit) and (self.text(end) != ';'):
            end = self.match[end] + 1 if self.text(end) in '([{' else end + 1
        call = self.lone_call(i, end)
        if call is not None:
            found.append(call)
        return end + 1

    def lone_call(self, i, end):
        """(line, callee) when tokens[i:end] is exactly one call."""
        while (self.text(i) == '(') and (self.match[i] == end - 1):
            i, end = i + 1, end - 1            # redundant parentheses
        if ((self.text(i) == '(') and (self.text(i + 1) == 'void') and (
                self.text(i + 2) == ')')):
            return None                         # an explicit discard
        tok = self.tokens[i] if 0 <= i < len(self.tokens) else None
        if (tok is not None) and (tok.kind == 'id') and (
                tok.text not in KEYWORDS) and (
                tok.text not in FUNCTION_MACROS) and (
                self.text(i + 1) == '(') and (self.match[i + 1] == end - 1):
            return tok.line, tok.text
        return None


class Model:
    """The scanned sources and the static call graph between them."""

    def __init__(self, sources):
        self.sources = sources
        self.by_name = {}
        for src in sources:
            for fn in src.funcs:
                self.by_name.setdefault(fn.name, []).append((src, fn))
        self.edges = {}
        for src in sources:
            for fn in src.funcs:
                out = self.edges[(src, fn)] = {}
                for i, name in calls(src.tokens, fn.brace, fn.end):
                    for target in self.definition(src, name):
                        out.setdefault(target, src.tokens[i].line)

    def definition(self, src, name):
        """The definitions a call to name inside src can reach."""
        defs = self.by_name.get(name, [])
        return [d for d in defs if d[0] is src] or defs

    def returns_void(self, src, name):
        """Whether every definition of name returns nothing."""
        return all(fn.void for _, fn in self.definition(src, name))


class Row:
    """One allowlist row; `left` counts how many uses it still exempts."""

    def __init__(self, line, count):
        self.line, self.left = line, count


def cells_of(line):
    """The cells of a Markdown table row; [] when the line is not one."""
    if not line.startswith('|'):
        return []
    return [cell.strip() for cell in line.strip().strip('|').split('|')]


def section(lines, number):
    """Line range [first, last) of the '### <number>' section of a plan."""
    opening = [i for i, line in enumerate(lines)
               if line.startswith('### ' + number + ' ')]
    if len(opening) != 1:
        raise GateError(f"section {number} not found exactly once")
    first = opening[0]
    following = [i for i, line in enumerate(lines) if i > first and (
        line.startswith('## ') or line.startswith('### '))]
    return first, following[0] if following else len(lines)


class Tables:
    """The reviewed exceptions of PLAN.md section 16.1."""

    def __init__(self, plan):
        self.plan = plan
        self.root = os.path.dirname(os.path.abspath(plan))
        self.reset()
        with open(plan, encoding='utf-8') as handle:
            self.parse(handle.read().split('\n'))

    def reset(self):
        self.directives, self.allocation, self.objects = {}, {}, {}

    def parse(self, lines):
        first, last = section(lines, '16.1')
        i = first
        while i < last:
            cells = cells_of(lines[i])
            if (len(cells) == 3) and (cells[0] in TABLES):
                i = self.read_table(getattr(self, TABLES[cells[0]]), lines, i)
            else:
                i += 1

    def read_table(self, table, lines, i):
        """Loads the table whose header is lines[i]; returns the next line."""
        if not all(c and set(c) <= set('-: ')
                   for c in cells_of(lines[i + 1])):
            raise GateError(f"{self.plan}:{i + 2}: no separator row")
        i += 2
        # A malformed row must stop the gate, not end the table silently.
        while (i < len(lines)) and lines[i].startswith('|'):
            cells = cells_of(lines[i])
            if len(cells) != 3:
                raise GateError(f"{self.plan}:{i + 1}: a row needs three "
                                "cells")
            head, span = ROW_RE.match(cells[0]), SPAN_RE.search(cells[1])
            if (head is None) or (span is None):
                raise GateError(f"{self.plan}:{i + 1}: a row needs a code "
                                "span in its first two cells")
            if not cells[2]:
                raise GateError(f"{self.plan}:{i + 1}: no justification")
            key = (head.group(2), span.group(1))
            if key in table:
                raise GateError(f"{self.plan}:{i + 1}: duplicate row")
            table[key] = Row(i + 1, int(head.group(1) or 1))
            i += 1
        return i

    def take(self, name, key):
        """True when a row exempts key; the row counts as used."""
        row = getattr(self, name).get(key)
        if (row is None) or (row.left <= 0):
            return False
        row.left -= 1
        return True

    def stale(self):
        """Rows that exempt nothing anymore."""
        out = []
        for name in sorted(set(TABLES.values())):
            out.extend(Finding(0, self.plan, row.line,
                               "stale allowlist row: " + repr(key))
                       for key, row in sorted(getattr(self, name).items())
                       if row.left > 0)
        return out


def check_control_flow(model, findings):
    """Rule 1."""
    for src in model.sources:
        for tok in src.tokens:
            if (tok.kind == 'id') and (tok.text == 'goto' or (
                    tok.text in JUMPS)):
                findings.add(Finding(1, src.path, tok.line,
                                     f"{tok.text} is not allowed"))
    for node in model.edges:
        path = cycle(model, node)
        if path:
            findings.add(Finding(1, node[0].path, node[1].line,
                                 "recursion: " + " -> ".join(
                                     fn.name for _, fn in path)))


def cycle(model, node):
    """The shortest call path from a function back to itself, else []."""
    parent, queue = {node: node}, [node]
    while queue:
        current = queue.pop(0)
        for nxt in sorted(model.edges.get(current, ()),
                          key=lambda n: (n[0].path, n[1].name)):
            if nxt == node:
                back = [current]
                while back[-1] != node:
                    back.append(parent[back[-1]])
                return [node] + back[-2::-1] + [node]
            if nxt not in parent:
                parent[nxt] = current
                queue.append(nxt)
    return []


def check_loops(model, findings):
    """Rule 2: for (;;) and while (1) show no bound in their header."""
    for src in model.sources:
        for index in src.unconditional_loops():
            fn = src.enclosing(index)
            where = f" in {fn.name}" if fn is not None else ''
            findings.add(Finding(2, src.path, src.tokens[index].line,
                                 "unconditional loop" + where))


def check_allocation(model, tables, findings):
    """Rule 3: a heap entry point is called only by a listed function."""
    for src in model.sources:
        for fn in src.funcs:
            hits = [i for i, name in calls(src.tokens, fn.brace, fn.end)
                    if name in HEAP_CALLS]
            if hits and not tables.take(
                    'allocation', (fn.name, rel(src.path, tables.root))):
                for i in hits:
                    findings.add(Finding(3, src.path, src.tokens[i].line,
                                         f"heap call in {fn.name}, which "
                                         "the allocation table omits"))


def check_length(model, findings):
    """Rule 4."""
    for src in model.sources:
        for fn in src.funcs:
            if fn.lines > MAX_FUNCTION_LINES:
                findings.add(Finding(4, src.path, fn.line,
                                     f"{fn.name} is {fn.lines} lines of "
                                     "code"))


def thin(counts):
    """Rule 5: fewer than two assertions per function on average."""
    return counts[0] < MIN_ASSERTIONS_PER_FUNCTION * counts[1]


def count_assertions(model):
    """V380_ASSERT uses and function definitions in the scanned code."""
    found = total = 0
    for src in model.sources:
        for fn in src.funcs:
            found += sum(1 for tok in src.tokens[fn.start:fn.end + 1]
                         if tok.text == 'V380_ASSERT')
            total += 1
    return found, total


def check_objects(model, tables, findings):
    """Rule 6."""
    for src in model.sources:
        for line, name in src.mutable_objects():
            if not tables.take('objects',
                               (name, rel(src.path, tables.root))):
                findings.add(Finding(6, src.path, line,
                                     f"mutable file-scope object {name}"))


def check_returns(model, findings):
    """Rule 7."""
    for src in model.sources:
        for fn in src.funcs:
            for line, name in src.discarded_calls(fn):
                known = name in model.by_name
                if (known and model.returns_void(src, name)) or (
                        not known and name in EXTERNAL_VOID):
                    continue
                findings.add(Finding(7, src.path, line,
                                     f"the result of {name}() is "
                                     "discarded"))


def check_preprocessor(model, tables, findings):
    """Rule 8."""
    for src in model.sources:
        path = rel(src.path, tables.root)
        directives = [(tok.line,) + directive(tok) for tok in src.tokens
                      if tok.kind == 'dir']
        stack = []
        for position, (line, kind, rest) in enumerate(directives):
            if kind in ('if', 'ifdef', 'ifndef'):
                if path.endswith('.h') and (position == 0) and (
                        kind == 'ifndef'):
                    stack.append(True)         # the include guard
                    continue
                allowed = tables.take('directives', ('#' + kind, path))
                stack.append(allowed)
                if not allowed:
                    findings.add(Finding(8, src.path, line,
                                         f"#{kind} is outside the "
                                         "conditional table"))
            elif kind == 'elif':
                findings.add(Finding(8, src.path, line,
                                     "#elif is never allowed"))
            elif kind == 'else':
                if not stack or not stack[-1]:
                    findings.add(Finding(8, src.path, line,
                                         "#else outside a listed "
                                         "conditional"))
            elif kind == 'endif':
                if stack:
                    stack.pop()
            elif kind == 'define':
                issue = define_issue(rest)
                if issue is not None:
                    findings.add(Finding(8, src.path, line,
                                         f"{rest.split()[0]}: {issue}"))
            elif kind != 'include':
                findings.add(Finding(8, src.path, line,
                                     f"#{kind} is not in the rule 8 set"))
        if stack:
            findings.add(Finding(8, src.path, src.tokens[-1].line,
                                 "unbalanced conditionals"))
        if path.endswith('.h'):
            findings.update(header_issue(src, directives))


def header_issue(src, directives):
    """The include guard of a header is the standard boilerplate."""
    if len(directives) < 3:
        line = directives[0][0] if directives else 1
        return {Finding(8, src.path, line, "header without an include "
                                           "guard")}
    first, second, last = directives[0], directives[1], directives[-1]
    ok = ((first[1], second[1]) == ('ifndef', 'define') and
          second[2] == first[2] and last[1] == 'endif' and
          src.tokens[-1].kind == 'dir' and last[0] == src.tokens[-1].line)
    if ok:
        return set()
    return {Finding(8, src.path, first[0],
                    "include guard is not #ifndef/#define ... #endif")}


def define_issue(rest):
    """Why a #define breaks rule 8, or None."""
    match = re.match(r'([A-Za-z_]\w*)(.*)', rest)
    if match is None:
        return "unnamed macro"
    name, tail = match.groups()
    function_like = tail.startswith('(')
    if function_like and (name not in FUNCTION_MACROS):
        return "function-like macro outside the reviewed two"
    params, body = '', tail
    if function_like:
        params, body = tail[:tail.index(')')], tail[tail.index(')') + 1:]
    if '...' in params:
        return "variadic macro"
    if '##' in body:
        return "token pasting"
    if re.search(r'\b%s\b' % re.escape(name), body):
        return "recursive macro"
    if ('#' in body) and (name != 'V380_ASSERT'):
        return "stringizing outside V380_ASSERT"
    return None


def check_pointers(model, findings):
    """Rule 9."""
    for src in model.sources:
        tokens = src.tokens
        for i, tok in enumerate(tokens):
            if tok.text == 'typedef':
                end = i
                while (end < len(tokens)) and (tokens[end].text != ';'):
                    end = match_end(src, end)
                if pointer_typedef(tokens, i, end):
                    findings.add(Finding(9, src.path, tok.line,
                                         "pointer typedef"))
        for i, tok in enumerate(tokens):
            issue = indirection(src, i) or function_pointer(src, i)
            if issue:
                findings.add(Finding(9, src.path, tok.line, issue))


def match_end(src, i):
    """The index after the token at i, or after its bracket group."""
    return src.match[i] + 1 if src.text(i) in '([{' else i + 1


def indirection(src, i):
    """Two levels of indirection at tokens[i], except the argv chain."""
    if src.text(i) != '*':
        return ''
    j = i + 1
    while src.text(j) in QUALIFIERS:
        j += 1
    if src.text(j) != '*':
        return ''
    k = j + 1
    while src.text(k) in QUALIFIERS:
        k += 1
    fn = src.enclosing(i)
    if (src.text(k) == 'argv') and (fn is not None) and (
            fn.name in ARGV_FUNCTIONS):
        return ''
    return "two levels of indirection"


def function_pointer(src, i):
    """A '(' '*' [name] ')' '(' declarator at tokens[i]."""
    if (src.text(i) != '(') or (src.text(i + 1) != '*'):
        return ''
    j = i + 1
    while src.text(j) == '*':
        j += 1
    if re.match(r'[A-Za-z_]', src.text(j)):
        j += 1
    if (src.text(j) == ')') and (src.text(j + 1) == '('):
        return "function pointer"
    return ''


def check(model, tables):
    """Every violation plus the assertion counts behind rule 5."""
    findings = set()
    check_control_flow(model, findings)
    check_loops(model, findings)
    check_allocation(model, tables, findings)
    check_length(model, findings)
    check_objects(model, tables, findings)
    check_returns(model, findings)
    check_preprocessor(model, tables, findings)
    check_pointers(model, findings)
    findings.update(tables.stale())
    return sorted(findings, key=lambda f: (f.path, f.line, f.rule)), \
        count_assertions(model)


def load(dirs, root):
    """Every C source and header below dirs, by relative path."""
    paths = []
    for directory in dirs:
        for base, _, names in os.walk(directory):
            paths.extend(os.path.join(base, name) for name in names
                         if name.endswith(('.c', '.h')))
    out = []
    for path in sorted(paths, key=lambda p: rel(p, root)):
        with open(path, encoding='utf-8') as handle:
            out.append(Source(path, handle.read()))
    return out


def markers(paths):
    """(rule, path, line) of every '// Xn' marker, n a rule number."""
    out = set()
    for path in paths:
        with open(path, encoding='utf-8') as handle:
            for number, line in enumerate(handle.read().split('\n'), 1):
                for rule in MARKER_RE.findall(line[line.rfind('//'):]
                                              if '//' in line else ''):
                    out.add((int(rule), os.path.abspath(path), number))
    return out


def rejects(plan, lines, what, failures):
    """The loader must refuse a malformed table."""
    table = Tables.__new__(Tables)
    table.plan, table.root = plan, '.'
    table.reset()
    try:
        table.parse(lines)
    except GateError:
        return
    print(f"self-test: the gate accepted {what}")
    failures.append(what)


def self_test(fixture_dir):
    """Every '// Xn' marker on a fixture line must have a finding for rule
    n there, and nothing unmarked may be reported."""
    failures = []
    plan = os.path.join(fixture_dir, 'plan.md')
    tables = Tables(plan)
    sources = load([fixture_dir], fixture_dir)
    findings, counts = check(Model(sources), tables)
    for f in findings:
        print(f"{rel(f.path, fixture_dir)}:{f.line}: rule {f.rule}: "
              f"{f.text}")
    marked = markers([plan] + [src.path for src in sources])
    got = {(f.rule, os.path.abspath(f.path), f.line) for f in findings}
    for rule, path, line in sorted(marked - got):
        print(f"self-test: rule {rule} not reported at "
              f"{rel(path, fixture_dir)}:{line}")
        failures.append(f"rule {rule} at line {line}")
    for rule, path, line in sorted(got - marked):
        print(f"self-test: unexpected rule {rule} finding at "
              f"{rel(path, fixture_dir)}:{line}")
        failures.append(f"rule {rule} at line {line}")
    if counts != FIXTURE_COUNTS:
        print(f"self-test: counted {counts[0]} assertions in {counts[1]} "
              f"functions, expected {FIXTURE_COUNTS[0]} in "
              f"{FIXTURE_COUNTS[1]}")
        failures.append("counts")
    if not thin((3, 2)) or thin((4, 2)):
        print("self-test: the rule 5 threshold is off (3 in 2 is thin, "
              "4 in 2 is not)")
        failures.append("threshold")
    rejects(plan, ['', '### 16.1 x', '| Directive | Location | Justification |',
                   '|---|---|---|', '| `#if` | `a.h` | |'],
            "a row without a justification", failures)
    rejects(plan, ['', '### 16.1 x', '| Directive | Location | Justification |',
                   '|---|---|---|', '| `#if` | `a.h` | why |',
                   '| `#elif` |'],
            "a malformed row", failures)
    rejects(plan, ['', '### 16.1 x', '| Function | Location | Justification |',
                   '|---|---|---|', '| no code span | `a.c` | why'],
            "a row without a code span", failures)
    rejects(plan, ['', '### 16.1 x', '| Object | Location | Justification |',
                   '|---|---|---|', '| `a` | `b.c` | why |',
                   '| `a` | `b.c` | again |'],
            "a duplicate row", failures)
    rejects(plan, ['### 16.2 elsewhere'], "a plan without section 16.1",
            failures)
    print(f"coding rules self-test: {len(failures)} failures, "
          f"{len(findings)} findings expected and found")
    return 1 if failures else 0


def gate(plan, dirs):
    tables = Tables(plan)
    model = Model(load(dirs, tables.root))
    findings, (found, total) = check(model, tables)
    for f in findings:
        where = f"{rel(f.path, tables.root)}:{f.line}: " if f.line else ''
        print(f"{where}rule {f.rule}: {f.text}")
    density = found / total if total else 0.0
    if not total or thin((found, total)):
        print(f"rule 5: {density:.2f} assertions per function (gate: "
              f"{MIN_ASSERTIONS_PER_FUNCTION:.2f})")
        findings.append(Finding(5, '', 0, 'assertion average'))
    print(f"coding rules: {len(findings)} violations; {total} functions, "
          f"{density:.2f} assertions per function")
    return 1 if findings else 0


def main(argv):
    try:
        if argv[:1] == ['--self-test']:
            return self_test(argv[1])
        if len(argv) < 2:
            print(__doc__)
            return 2
        return gate(argv[0], argv[1:])
    except GateError as problem:
        print(f"coding rules: cannot check: {problem}")
        return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
