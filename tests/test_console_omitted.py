"""Cover console counts when the report retains only a prefix of the full list."""

from unittest import TestCase

from gokdogan.report import _more


class TestConsoleOmitted(TestCase):
    def test_total_includes_names_not_in_the_retained_prefix(self):
        names = ["alpha", "beta", "gamma"]
        self.assertEqual(_more(names, 2, total=9), "alpha, beta, +7 more")
        self.assertEqual(_more(names, 3, total=9), "alpha, beta, gamma, +6 more")

    def test_no_suffix_when_the_limit_matches_or_exceeds_the_total(self):
        self.assertEqual(_more(["alpha", "beta"], 2, total=2), "alpha, beta")
        self.assertEqual(_more(["alpha"], 2), "alpha")
        self.assertEqual(_more([], 2), "")

    def test_unspecified_total_uses_the_supplied_list(self):
        self.assertEqual(_more(["alpha", "beta", "gamma"], 2), "alpha, beta, +1 more")
