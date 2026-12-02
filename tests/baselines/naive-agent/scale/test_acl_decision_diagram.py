"""Compare compiled ACLs and queries with exhaustive first-match packet evaluation."""

import itertools
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from scale.acl_decision_diagram import compile_policy


def inside(box, packet):
    return len(box) == len(packet) and all(lo <= p <= hi for (lo, hi), p in zip(box, packet))


def permits(chain, packet):
    return next((r['permit'] for r in chain['rules'] if inside(r['region'], packet)), chain['defaultPolicy'])


def evaluate(nodes, root, packet):
    while not nodes[root]['isLeaf']:
        node = nodes[root]
        root = node['lowerChild'] if packet[node['field']] <= node['upperBound'] else node['upperChild']
    return nodes[root]['decision']


def cases(count=240):
    rng = random.Random(20261202)
    result = []
    for number in range(count):
        dimensions = number % 4
        def box():
            return [sorted([rng.randrange(5), rng.randrange(5)]) for _ in range(dimensions)]
        chain = dict(device=str(number), hook='FORWARD', defaultPolicy=rng.choice([False, True]),
                     rules=[dict(region=box(), permit=rng.choice([False, True])) for _ in range(rng.randrange(12))],
                     queries=[dict(clause='test', scope=box(), exceptions=[box() for _ in range(rng.randrange(4))],
                                   mustPermit=rng.choice([False, True])) for _ in range(8)])
        compiled, _ = compile_policy(dict(chains=[chain]))
        packets = list(itertools.product(range(5), repeat=dimensions))
        for packet in packets:
            if not inside(compiled['diagram']['chains'][0]['domain'], packet):
                continue
            if evaluate(compiled['diagram']['nodes'], compiled['diagram']['chains'][0]['root'], packet) != permits(chain, packet):
                raise AssertionError((number, packet, 'compiled ACL differs'))
        for query, outcome in zip(chain['queries'], compiled['outcomes'][0]):
            tested = [p for p in packets if inside(query['scope'], p) and
                      not any(inside(exception, p) for exception in query['exceptions'])]
            expected = all(permits(chain, p) == query['mustPermit'] for p in tested)
            if outcome['agrees'] != expected:
                raise AssertionError((number, query, outcome, 'query differs'))
            if not expected and (tuple(outcome['packet']) not in tested or
                                 permits(chain, outcome['packet']) == query['mustPermit']):
                raise AssertionError((number, 'invalid counterexample'))
        result.append(compiled)
    return result


class CompiledAclTests(unittest.TestCase):
    def test_exhaustive_packets_and_queries(self):
        self.assertEqual(len(cases()), 240)

    def test_prefix_shadowing_and_default_accept(self):
        chain = dict(device='gateway', hook='INPUT', defaultPolicy=True,
                     rules=[dict(region=[[0, 255], [20, 30]], permit=False),
                            dict(region=[[10, 10], [25, 25]], permit=True)],
                     queries=[dict(clause='deny', scope=[[10, 10], [25, 25]], exceptions=[], mustPermit=False),
                              dict(clause='outside', scope=[[256, 100000]], exceptions=[], mustPermit=True)])
        chain['queries'][1]['scope'].append([20, 30])
        result, _ = compile_policy(dict(chains=[chain]))
        self.assertTrue(all(row['agrees'] for row in result['outcomes'][0]))

    def test_shared_exceptions_and_all_packet_fields(self):
        scope = [[0, 10] for _ in range(13)]
        exception = [band[:] for band in scope]
        exception[12] = [1, 1]
        chain = dict(device='gateway', hook='INPUT', defaultPolicy=False,
                     rules=[dict(region=exception, permit=True)],
                     queries=[dict(clause=str(i), scope=scope, exceptions=[exception], mustPermit=False) for i in range(20)])
        result, stats = compile_policy(dict(chains=[chain, chain]))
        self.assertEqual(stats['exception_sets'], 1)
        self.assertGreater(stats['shared_programs'], 0)
        self.assertTrue(all(row['agrees'] for rows in result['outcomes'] for row in rows))

    def test_lean_checks_generated_cases(self):
        from measure import typecheck
        source = HERE / 'CompiledPolicyRegression.lean'
        with tempfile.TemporaryDirectory(prefix='tdn-compiled-acl-') as temporary:
            result = typecheck(source, Path(temporary) / 'checked', {'cases': cases()},
                               set(source.read_text().splitlines()))
            self.assertEqual(result['status'], 'pass', result.get('errors'))

    def test_bad_compilation_is_not_a_network_violation(self):
        from measure import typecheck
        clauses = ['MSC-PF-25', 'MSC-PF-23', 'MSC-PF-5', 'MSC-PF-18',
                   'MSC-OR-10', 'MSC-PF-10', 'MSC-PF-20', 'MSC-PF-27']
        chain = dict(device='gateway', hook='INPUT', defaultPolicy=False, rules=[],
                     queries=[dict(clause=clause, scope=[[0, 255]], exceptions=[], mustPermit=False)
                              for clause in clauses])
        evidence, _ = compile_policy(dict(chains=[chain], registeredPanel=True, checkIPv4Options=True))
        source = HERE / 'ServicePolicyChecks.lean'
        with tempfile.TemporaryDirectory(prefix='tdn-compiled-acl-') as temporary:
            valid = typecheck(source, Path(temporary) / 'valid', evidence, set(source.read_text().splitlines()))
            self.assertEqual(valid['status'], 'pass', valid.get('errors'))
            evidence['diagram']['chains'][0]['root'] = 1
            invalid = typecheck(source, Path(temporary) / 'invalid', evidence, set(source.read_text().splitlines()))
            self.assertEqual(invalid['status'], 'checker_error', invalid.get('errors'))
            self.assertTrue(any('compiled_policy_checked' in name for name in invalid['failed_obligations']))


if __name__ == '__main__':
    unittest.main()
