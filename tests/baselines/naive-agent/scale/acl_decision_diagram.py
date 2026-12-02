"""Compile ordered packet-region rules into shared, independently checked decision diagrams."""

from collections import Counter
from functools import lru_cache
from time import monotonic


def region(value):
    return tuple(tuple(band) for band in value)


def nonempty(box):
    return all(lo <= hi for lo, hi in box)


def overlaps(left, right):
    return len(left) == len(right) and all(a <= d and c <= b for (a, b), (c, d) in zip(left, right))


def covers(outer, inner):
    return len(outer) == len(inner) and all(a <= c and d <= b for (a, b), (c, d) in zip(outer, inner))


def cut_region(box, field, upper, lower):
    lo, hi = box[field]
    band = (lo, min(hi, upper)) if lower else (max(lo, upper + 1), hi)
    return box[:field] + (band,) + box[field + 1:]


def domain_of(boxes, dimensions):
    if any(len(box) != dimensions for box in boxes):
        raise ValueError("Every rule, query, and exception must use the same packet fields")
    return tuple((0, max((box[i][1] for box in boxes), default=0)) for i in range(dimensions))


class Compiler:
    def __init__(self):
        self.nodes = [self.leaf(False), self.leaf(True)]
        self.unique = {}
        self.program_cache = {}
        self.stats = Counter()

    @staticmethod
    def leaf(decision):
        return dict(isLeaf=True, decision=decision, field=0, upperBound=0, lowerChild=0, upperChild=0)

    def branch(self, field, upper, left, right):
        key = field, upper, left, right
        if key not in self.unique:
            self.unique[key] = len(self.nodes)
            self.nodes.append(dict(isLeaf=False, decision=False, field=field, upperBound=upper,
                                   lowerChild=left, upperChild=right))
        else:
            self.stats['shared_nodes'] += 1
        return self.unique[key]

    def compile(self, rules, default, domain):
        key = tuple((region(r['region']), r['permit']) for r in rules), default, domain
        if key in self.program_cache:
            self.stats['shared_programs'] += 1
            return self.program_cache[key]
        source = key[0]

        def build(active, box):
            self.stats['compilation_visits'] += 1
            active = tuple(i for i in active if overlaps(source[i][0], box))
            if not active or not nonempty(box):
                return int(default)
            first, decision = source[active[0]]
            if covers(first, box):
                return int(decision)
            if all(source[i][1] == default for i in active):
                return int(default)
            candidates = []
            for field, (lo, hi) in enumerate(box):
                boundaries = sorted({b for i in active for b in
                                     (source[i][0][field][0] - 1, source[i][0][field][1])
                                     if lo <= b < hi})
                if not boundaries:
                    continue
                cut = boundaries[len(boundaries) // 2]
                left = sum(source[i][0][field][0] <= cut for i in active)
                right = sum(source[i][0][field][1] > cut for i in active)
                order = (4, 5, 6, 7, 0, 1, 2, 3, 8, 9, 10)
                priority = order.index(field) if field in order else len(order) + field
                candidates.append((priority, max(left, right), left + right, field, cut))
            if not candidates:
                raise ValueError("A nonuniform ACL region has no separating boundary")
            _, _, _, field, cut = min(candidates)
            left = build(active, cut_region(box, field, cut, True))
            right = build(active, cut_region(box, field, cut, False))
            return self.branch(field, cut, left, right)

        root = build(tuple(range(len(source))), domain)
        self.program_cache[key] = root
        return root

    def disagreement(self, root, exception_root, scope, expected):
        @lru_cache(maxsize=None)
        def uncovered(node_id, box):
            if not nonempty(box):
                return None
            node = self.nodes[node_id]
            if node['isLeaf']:
                return None if node['decision'] else tuple(lo for lo, _ in box)
            field, upper = node['field'], node['upperBound']
            left = uncovered(node['lowerChild'], cut_region(box, field, upper, True))
            return left if left is not None else uncovered(node['upperChild'], cut_region(box, field, upper, False))

        @lru_cache(maxsize=None)
        def search(node_id, box):
            self.stats['query_visits'] += 1
            if not nonempty(box):
                return None
            node = self.nodes[node_id]
            if node['isLeaf']:
                return None if node['decision'] == expected else uncovered(exception_root, box)
            field, upper = node['field'], node['upperBound']
            left = search(node['lowerChild'], cut_region(box, field, upper, True))
            return left if left is not None else search(node['upperChild'], cut_region(box, field, upper, False))

        return search(root, scope)


def compile_policy(evidence):
    started = monotonic()
    compiler = Compiler()
    exception_groups = {}
    for chain in evidence['chains']:
        for query in chain['queries']:
            key = len(query['scope']), tuple(region(box) for box in query['exceptions'])
            entry = exception_groups.setdefault(key, dict(scopes=[], index=len(exception_groups)))
            entry['scopes'].append(region(query['scope']))
    exceptions = []
    for (dimensions, boxes), entry in exception_groups.items():
        domain = domain_of([*boxes, *entry['scopes']], dimensions)
        rules = [dict(region=box, permit=True) for box in boxes]
        root = compiler.compile(rules, False, domain)
        exceptions.append(dict(domain=domain, regions=boxes, root=root))
    plans = []
    outcomes = []
    for chain in evidence['chains']:
        if not chain['queries']:
            raise ValueError("A compiled ACL chain must have at least one query")
        dimensions = len(chain['queries'][0]['scope'])
        domain = domain_of([region(r['region']) for r in chain['rules']] +
                           [region(q['scope']) for q in chain['queries']], dimensions)
        root = compiler.compile(chain['rules'], chain['defaultPolicy'], domain)
        refs, answers = [], []
        for query in chain['queries']:
            key = dimensions, tuple(region(box) for box in query['exceptions'])
            index = exception_groups[key]['index']
            refs.append(index)
            packet = compiler.disagreement(root, exceptions[index]['root'], region(query['scope']), query['mustPermit'])
            answers.append(dict(agrees=packet is None, packet=[] if packet is None else packet))
        plans.append(dict(domain=domain, root=root, exceptions=refs))
        outcomes.append(answers)
    diagram = dict(nodes=compiler.nodes, exceptions=exceptions, chains=plans)
    stats = dict(compiler.stats, nodes=len(compiler.nodes), chains=len(plans),
                 exception_sets=len(exceptions), queries=sum(map(len, outcomes)),
                 seconds=monotonic()-started)
    return {**evidence, 'diagram': diagram, 'outcomes': outcomes}, stats
