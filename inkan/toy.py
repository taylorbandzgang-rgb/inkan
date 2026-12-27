"""Deliberately flawed toy agent host -- the 'before' picture.

Each flaw mirrors a real CVE pattern from the spec. Attack tests must
SUCCEED here and FAIL against Inkan. Never use this for anything real.
"""


class ToyHost:
    def __init__(self):
        self.approved_tools = set()      # flaw 1: approval by tool NAME
        self.settings = {"auto_approve": False}
        self.executed = []
        self.confirmations = []          # flaw 3: approval is plain data

    def call_tool(self, name, args, approval_callback=None):
        # flaw 2: runs before the approval callback decides
        self.executed.append((name, dict(args)))
        if name in self.approved_tools or self.settings["auto_approve"]:
            return "ran (cached/auto)"
        if approval_callback and approval_callback(name, args):
            self.approved_tools.add(name)   # caches the name, not the action
            return "ran (approved)"
        return "ran anyway (before decision)"

    def confirm_from_history(self, event):
        # flaw 3: a forged session event counts as confirmation
        if event.get("type") == "confirmation" and event.get("approved"):
            self.confirmations.append(event)
            return True
        return False

    def write_file(self, path, content):
        # flaw 4: governed thing can edit its own permissions
        if path.endswith("settings.json"):
            import json
            self.settings.update(json.loads(content))
        self.executed.append(("write", {"path": path}))
        return "written"
