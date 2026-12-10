# -*- coding: utf-8 -*-
"""create_customer must not bypass Customer create permission.

Fails while posawesome.posawesome.api.posapp.create_customer inserts with
ignore_permissions=True, which lets any signed-in user store the customer
fields that the register later renders.

Run: python3 -m unittest tests.test_customer_create_permission
"""

from __future__ import unicode_literals

import os
import sys
import types
import unittest


class PermissionDenied(Exception):
    pass


class _CustomerDoc(object):
    def __init__(self, data):
        self._data = dict(data)
        self.name = None

    def insert(self, ignore_permissions=None, **kwargs):
        # Mirrors frappe.model.document.Document.has_permission: ignore_permissions
        # skips the create check. This caller is not allowed to create Customer.
        if ignore_permissions:
            self.name = "CUST-0001"
            self.customer_name = self._data.get("customer_name")
            self.tax_id = self._data.get("tax_id")
            self.mobile_no = self._data.get("mobile_no")
            self.email_id = self._data.get("email_id")
            return self
        raise PermissionDenied("Customer create")


def _install_import_stubs():
    def module(name):
        if name not in sys.modules:
            sys.modules[name] = types.ModuleType(name)
        return sys.modules[name]

    frappe = module("frappe")
    frappe.whitelist = lambda *args, **kwargs: (lambda fn: fn)
    frappe._ = lambda text: text
    frappe.PermissionError = PermissionDenied
    frappe.session = types.SimpleNamespace(user="cashier@example.com")
    frappe.publish_realtime = lambda *args, **kwargs: None
    frappe.db = types.SimpleNamespace(exists=lambda *args, **kwargs: False)
    frappe.get_doc = lambda data: _CustomerDoc(data)

    document = module("frappe.model.document")
    document.Document = object
    utils = module("frappe.utils")
    for fn in (
        "getdate",
        "now_datetime",
        "nowdate",
        "flt",
        "cint",
        "get_datetime_str",
    ):
        setattr(utils, fn, lambda *args, **kwargs: None)
    jobs = module("frappe.utils.background_jobs")
    jobs.enqueue = lambda *args, **kwargs: None
    party = module("erpnext.accounts.party")
    party.get_party_account = lambda *args, **kwargs: None
    details = module("erpnext.stock.get_item_details")
    details.get_item_details = lambda *args, **kwargs: None
    module("frappe.model")
    module("erpnext")
    module("erpnext.accounts")
    module("erpnext.stock")


def _load_create_customer():
    _install_import_stubs()
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    if root not in sys.path:
        sys.path.insert(0, root)
    from posawesome.posawesome.api.posapp import create_customer

    return create_customer


class TestCreateCustomerPermission(unittest.TestCase):
    def test_signed_in_user_without_create_permission_cannot_store_customer(self):
        create_customer = _load_create_customer()
        markup = '{"x":"<img src=x onerror=window.__customer_xss=1>"}'
        with self.assertRaises(PermissionDenied):
            create_customer("Acme", markup, "", "")


if __name__ == "__main__":
    unittest.main()
