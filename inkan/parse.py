"""Lexer + recursive-descent parser for Inkan v0.1 (spec subset)."""
import re
from dataclasses import dataclass, field


class ParseError(Exception):
    pass


TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*)
  | (?P<string>"(?:[^"\\]|\\.)*")
  | (?P<number>\d+(?:\.\d+)?[a-z]*)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<sym>==|<=|>=|->|[{}()<>|,:.=*])
""", re.VERBOSE)


@dataclass
class Tok:
    kind: str
    text: str
    pos: int


def lex(src: str):
    toks, i = [], 0
    while i < len(src):
        m = TOKEN_RE.match(src, i)
        if not m:
            raise ParseError(f"bad character {src[i]!r} at {i}")
        i = m.end()
        kind = m.lastgroup
        if kind in ("ws", "comment"):
            continue
        toks.append(Tok(kind, m.group(), m.start()))
    toks.append(Tok("eof", "", len(src)))
    return toks


@dataclass
class Program:
    version: str = ""
    principals: dict = field(default_factory=dict)   # name -> key str
    approvers: dict = field(default_factory=dict)
    signers: dict = field(default_factory=dict)      # {"need":2,"keys":[...]}
    resources: dict = field(default_factory=dict)    # name -> {kind,path,secret}
    types: dict = field(default_factory=dict)        # name -> [literals]
    actions: dict = field(default_factory=dict)      # name -> action dict
    allows: list = field(default_factory=list)


class Parser:
    def __init__(self, src):
        self.toks = lex(src)
        self.i = 0

    def peek(self): return self.toks[self.i]
    def next(self):
        t = self.toks[self.i]; self.i += 1; return t
    def expect(self, text):
        t = self.next()
        if t.text != text:
            raise ParseError(f"expected {text!r} got {t.text!r} at {t.pos}")
        return t
    def accept(self, text):
        if self.peek().text == text:
            self.next(); return True
        return False
    def ident(self):
        t = self.next()
        if t.kind != "ident":
            raise ParseError(f"expected identifier got {t.text!r} at {t.pos}")
        return t.text
    def string(self):
        t = self.next()
        if t.kind != "string":
            raise ParseError(f"expected string got {t.text!r} at {t.pos}")
        return bytes(t.text[1:-1], "utf-8").decode("unicode_escape")

    def parse(self) -> Program:
        p = Program()
        self.expect("inkan")
        p.version = self.next().text
        while self.peek().kind != "eof":
            kw = self.peek().text
            if kw == "principal":
                self.next(); name = self.ident(); self.expect("=")
                self.expect("key"); p.principals[name] = self.string()
            elif kw == "approver":
                self.next(); name = self.ident(); self.expect("=")
                self.expect("key"); p.approvers[name] = self.string()
            elif kw == "signers":
                self.next(); need = int(self.next().text)
                self.expect("of"); self.expect("{")
                keys = [self.string()]
                while self.accept(","):
                    keys.append(self.string())
                self.expect("}")
                p.signers = {"need": need, "keys": keys}
            elif kw == "resource":
                self.next(); name = self.ident(); self.expect(":")
                kind = self.ident(); self.expect("at"); path = self.string()
                secret = None
                if self.accept("secret"):
                    self.expect("env"); secret = self.string()
                p.resources[name] = {"kind": kind, "path": path, "secret": secret}
            elif kw == "type":
                self.next(); name = self.ident(); self.expect("=")
                lits = [self.string()]
                while self.accept("|"):
                    lits.append(self.string())
                p.types[name] = lits
            elif kw == "action":
                a = self.parse_action()
                p.actions[a["name"]] = a
            elif kw == "allow":
                p.allows.append(self.parse_allow())
            else:
                raise ParseError(f"unknown declaration {kw!r} at {self.peek().pos}")
        return p

    def parse_action(self):
        self.expect("action"); name = self.ident(); self.expect("(")
        params = []
        if self.peek().text != ")":
            while True:
                pname = self.ident(); self.expect(":")
                ptype = self.ident()
                arg = None
                if self.accept("<"):
                    arg = self.next().text  # resource name or size
                    self.expect(">")
                params.append({"name": pname, "type": ptype, "arg": arg})
                if not self.accept(","):
                    break
        self.expect(")"); self.expect("uses")
        effects = []
        while True:
            mode = self.ident()  # read|write
            res = self.ident()
            effects.append((mode, res))
            if not self.accept(","):
                break
        self.expect("{")
        lets, plans = [], []
        while self.peek().text != "}":
            if self.accept("let"):
                var = self.ident(); self.expect("="); self.expect("read")
                res = self.ident(); self.expect("."); op = self.ident()
                args = self.parse_args()
                lets.append({"var": var, "resource": res, "op": op, "args": args})
            elif self.accept("plan"):
                res = self.ident(); self.expect("."); op = self.ident()
                args = self.parse_args()
                plans.append({"resource": res, "op": op, "args": args})
            else:
                raise ParseError(f"expected let/plan at {self.peek().pos}")
        self.expect("}")
        return {"name": name, "params": params, "effects": effects,
                "lets": lets, "plans": plans}

    def parse_args(self):
        self.expect("("); args = []
        if self.peek().text != ")":
            while True:
                # named arg: name: value | positional value
                save = self.i
                if self.peek().kind == "ident" and self.toks[self.i + 1].text == ":":
                    key = self.ident(); self.expect(":")
                    args.append((key, self.parse_value()))
                else:
                    self.i = save
                    args.append((None, self.parse_value()))
                if not self.accept(","):
                    break
        self.expect(")")
        return args

    def parse_value(self):
        t = self.peek()
        if t.kind == "string":
            return ("lit", self.string())
        if t.kind == "ident":
            name = self.ident()
            if self.accept("."):
                return ("field", name, self.ident())
            return ("var", name)
        raise ParseError(f"bad value {t.text!r} at {t.pos}")

    def parse_allow(self):
        self.expect("allow")
        principal = self.next().text  # may be * -> checker rejects
        action = self.next().text
        self.expect("("); names = []
        if self.peek().text != ")":
            names.append(self.ident())
            while self.accept(","):
                names.append(self.ident())
        self.expect(")")
        pred = None
        if self.accept("when"):
            pred = self.parse_pred()
        if self.accept("auto"):
            mode = {"kind": "auto"}
        else:
            self.expect("ask"); who = self.ident()
            self.expect("expires"); dur = self.next().text
            mode = {"kind": "ask", "approver": who, "expires": dur}
        limit = None
        if self.accept("limit"):
            n = int(self.next().text); self.expect("per")
            limit = {"count": n, "per": self.next().text}
        return {"principal": principal, "action": action, "names": names,
                "when": pred, "mode": mode, "limit": limit}

    def parse_pred(self):
        left = self.parse_atom()
        while self.peek().text in ("and", "or"):
            op = self.next().text
            left = (op, left, self.parse_atom())
        return left

    def parse_atom(self):
        if self.accept("("):
            p = self.parse_pred(); self.expect(")"); return p
        name = self.ident()
        op = self.next().text
        if op not in ("==", "matches", "<="):
            raise ParseError(f"bad predicate operator {op!r}")
        t = self.peek()
        lit = self.string() if t.kind == "string" else self.next().text
        return ("atom", name, op, lit)


def parse(src: str) -> Program:
    return Parser(src).parse()


def duration_seconds(d: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", d)
    if not m:
        raise ParseError(f"bad duration {d!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
