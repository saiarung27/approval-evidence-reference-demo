import copy
import unittest
from action_reference import *
from fresh_binding import fresh_operation

class TestActionReference(unittest.TestCase):
    def setUp(self):
        self.operation=fresh_operation()
        self.terms=self.operation["terms"]
        self.action=terms_to_action(self.terms)
    def test_decimal_string_to_integer_minor_units(self):
        self.assertEqual(self.action["amount_minor"],1250)
        self.assertEqual(self.action["currency"],"USD")
    def test_changed_machine_fields_change_reference(self):
        old=action_reference_hash(self.action)
        for key,value in (("agent_id","different"),("category","travel"),
                          ("counterparty","other.example"),("description","pens")):
            changed=dict(self.terms,**{key:value})
            self.assertNotEqual(action_reference_hash(terms_to_action(changed)),old)
        changed=copy.deepcopy(self.terms)
        changed["amount"]["amount"]="14.00"
        self.assertNotEqual(action_reference_hash(terms_to_action(changed)),old)
    def test_bad_amounts_rejected(self):
        for amount in (12.5,"12.500","12"," 12.50","1e2","0.00","-12.50"):
            changed=copy.deepcopy(self.terms);changed["amount"]["amount"]=amount
            with self.subTest(amount=amount),self.assertRaises(ValueError):terms_to_action(changed)
    def test_unmapped_terms_refused(self):
        with self.assertRaises(ValueError): terms_to_action(dict(self.terms,shipping="extra"))
    def test_non_usd_refused(self):
        changed=copy.deepcopy(self.terms);changed["amount"]["currency"]="EUR"
        with self.assertRaises(ValueError): terms_to_action(changed)
