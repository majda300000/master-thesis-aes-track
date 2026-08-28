class Taint:
    def __init__(self, sources=None):
        self.sources = set(sources or [])

    def merge(self, other):
        return Taint(sources=self.sources | other.sources)

    def to_dict(self):
        return {"sources": list(self.sources)}