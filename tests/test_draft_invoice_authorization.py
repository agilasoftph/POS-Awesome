# -*- coding: utf-8 -*-
# Authorization tests for draft sales-invoice writes.
#
# These tests fail while update_invoice, submit_invoice, and save_draft_invoice
# apply a caller-supplied invoice id (or a new draft) with permission checks
# disabled. They pass once a draft is changed only for a caller who has the
# matching Sales Invoice permission and whose open POS Opening Shift owns the
# invoice, the permission-bypass flag is gone, and a later load cannot retarget
# the write.
#
# Run from the repository root:
#   python3 -m unittest tests.test_draft_invoice_authorization
#
# delete_invoice is not covered. Its force flag does not skip the delete
# permission check. get_draft_invoices, create_customer, and set_customer_info
# are different operations and are not covered here.

from __future__ import unicode_literals

import copy
import inspect
import json
import sys
import types
import unittest


def _install_frappe_stub():
	"""Install the Frappe v13.0.0 permission gate these methods actually hit.

	The product imports Frappe and ERPNext at module import. This stub is the
	slice of that stack the invoice methods execute: whitelist registration,
	argument filtering, document load, and Document.save / submit. Permission
	short-circuit and submitted-document rejection follow the v13.0.0 sources
	cited on the methods below. Role rights are the Sales Invoice DocPerm rows
	shipped in ERPNext v13.0.0.
	"""
	if getattr(_install_frappe_stub, "done", False):
		return
	_install_frappe_stub.done = True

	frappe_mod = types.ModuleType("frappe")
	frappe_mod.whitelisted = []
	frappe_mod.guest_methods = []
	frappe_mod.xss_safe_methods = []
	frappe_mod.allowed_http_methods_for_whitelisted_func = {}

	def whitelist(allow_guest=False, xss_safe=False, methods=None):
		# frappe v13.0.0 frappe/__init__.py:539-571
		if not methods:
			methods = ["GET", "POST", "PUT", "DELETE"]

		def innerfn(fn):
			frappe_mod.whitelisted.append(fn)
			frappe_mod.allowed_http_methods_for_whitelisted_func[fn] = methods
			if allow_guest:
				frappe_mod.guest_methods.append(fn)
				if xss_safe:
					frappe_mod.xss_safe_methods.append(fn)
			return fn

		return innerfn

	frappe_mod.whitelist = whitelist
	frappe_mod.PermissionError = type("PermissionError", (Exception,), {})
	frappe_mod.ValidationError = type("ValidationError", (Exception,), {})
	frappe_mod.UpdateAfterSubmitError = type(
		"UpdateAfterSubmitError", (frappe_mod.ValidationError,), {}
	)
	frappe_mod.DoesNotExistError = type("DoesNotExistError", (Exception,), {})
	frappe_mod.DocstatusTransitionError = type(
		"DocstatusTransitionError", (frappe_mod.ValidationError,), {}
	)

	def throw(msg, exc=None):
		# frappe.throw raises the given exception type.
		raise exc or frappe_mod.ValidationError(msg)

	frappe_mod.throw = throw
	frappe_mod._ = lambda text, *args, **kwargs: text

	class Session(object):
		def __init__(self, user="Guest"):
			self.user = user

		def __getitem__(self, key):
			if key == "user":
				return self.user
			raise KeyError(key)

	frappe_mod.session = Session("Guest")
	frappe_mod.flags = types.SimpleNamespace()

	def publish_realtime(*args, **kwargs):
		return None

	frappe_mod.publish_realtime = publish_realtime

	# ERPNext v13.0.0 sales_invoice.json permission rows at permlevel 0.
	# The "All" row is permlevel 1 and does not grant document rights
	# (frappe v13.0.0 frappe/permissions.py get_role_permissions).
	sales_invoice_perms = {
		"Accounts Manager": {
			"read", "write", "create", "delete", "submit", "cancel", "amend",
		},
		"Accounts User": {
			"read", "write", "create", "submit", "amend",
		},
	}

	def has_permission(doctype=None, ptype="read", doc=None, user=None, verbose=False, throw=False, **kwargs):
		# frappe v13.0.0 frappe/permissions.py has_permission.
		# Administrator is allowed. Everyone else needs a permlevel-0 role row.
		# Document.flags.ignore_permissions is not consulted here; Document.has_permission
		# returns before this call when that flag is set (document.py:188-195).
		if not user:
			user = frappe_mod.session.user
		if user == "Administrator":
			return True
		if doctype != "Sales Invoice":
			return False
		roles = WORLD.roles.get(user, [])
		allowed = set()
		for role in roles:
			allowed |= sales_invoice_perms.get(role, set())
		return ptype in allowed

	frappe_mod.has_permission = has_permission

	class Doc(object):
		def __init__(self):
			self.flags = types.SimpleNamespace(ignore_permissions=False)
			self.load_token = None

		def get(self, key=None, default=None):
			if key is None:
				return dict(self.__dict__)
			return self.__dict__.get(key, default)

		def update(self, values):
			# frappe v13.0.0 frappe/model/base_document.py:94-114
			for key, value in values.items():
				setattr(self, key, value)
			return self

		def set_missing_values(self, for_validate=False):
			# ERPNext v13.0.0 accounts_controller.set_missing_item_details keeps a
			# supplied rate: rate is not in force_item_fields (accounts_controller.py:29-30)
			# and an already-set field is not overwritten (accounts_controller.py:333-336).
			# Customer and discount_amount are filled only when missing
			# (selling_controller.set_missing_values -> update_if_missing).
			return None

		def has_permission(self, permtype="read", verbose=False):
			# frappe v13.0.0 frappe/model/document.py:188-195
			if self.flags.ignore_permissions:
				return True
			return frappe_mod.has_permission(self.doctype, permtype, self)

		def check_permission(self, permtype="read", permlevel=None):
			# frappe v13.0.0 frappe/model/document.py:183-186
			if not self.has_permission(permtype):
				raise frappe_mod.PermissionError

		def check_docstatus_transition(self, docstatus):
			# frappe v13.0.0 frappe/model/document.py:719-748
			if not self.docstatus:
				self.docstatus = 0
			if docstatus == 0:
				if self.docstatus == 0:
					self._action = "save"
				elif self.docstatus == 1:
					self._action = "submit"
					self.check_permission("submit")
				else:
					raise frappe_mod.DocstatusTransitionError
			elif docstatus == 1:
				if self.docstatus == 1:
					self._action = "update_after_submit"
					self.check_permission("submit")
				elif self.docstatus == 2:
					self._action = "cancel"
					self.check_permission("cancel")
				else:
					raise frappe_mod.DocstatusTransitionError
			elif docstatus == 2:
				raise frappe_mod.ValidationError

		def validate_update_after_submit(self, stored):
			# frappe v13.0.0 frappe/model/base_document.py:730-750.
			# Sales Invoice customer, items, and discount_amount have no
			# allow_on_submit in ERPNext v13.0.0 sales_invoice.json.
			watched = ("customer", "discount_amount", "items", "company", "grand_total")
			for key in watched:
				if freeze(self.get(key)) != stored.get(key):
					raise frappe_mod.UpdateAfterSubmitError

		def save(self, *args, **kwargs):
			# frappe v13.0.0 frappe/model/document.py:286-342
			if kwargs.get("ignore_permissions") is not None:
				self.flags.ignore_permissions = kwargs.get("ignore_permissions")
			if self.get("__islocal") or not self.get("name"):
				self.check_permission("create")
				if not self.get("name"):
					WORLD.seq += 1
					self.name = "ACC-SINV-NEW-{0}".format(WORLD.seq)
				self.docstatus = self.docstatus or 0
				WORLD.persist(self)
				return self
			stored = WORLD.store.get(self.doctype, {}).get(self.name)
			if stored is None:
				raise frappe_mod.DoesNotExistError
			self.check_permission("write")
			self.check_docstatus_transition(stored.get("docstatus") or 0)
			if getattr(self, "_action", None) == "update_after_submit":
				self.validate_update_after_submit(stored)
			WORLD.persist(self)
			return self

		def submit(self):
			# frappe v13.0.0 frappe/model/document.py:914-916
			self.docstatus = 1
			self.save()

	def materialize(data):
		payload = copy.deepcopy(data)
		payments = []
		for payment in payload.get("payments") or []:
			if isinstance(payment, dict):
				payments.append(types.SimpleNamespace(**payment))
			else:
				payments.append(payment)
		payload["payments"] = payments
		doc = Doc()
		for key, value in payload.items():
			setattr(doc, key, value)
		WORLD.seq += 1
		doc.load_token = WORLD.seq
		doc.flags = types.SimpleNamespace(ignore_permissions=False)
		return doc

	def get_doc(*args, **kwargs):
		# frappe v13.0.0 frappe/model/document.py:25-76 and Document.load_from_db.
		# Loading by name does not check read or write permission.
		if args and isinstance(args[0], str):
			doctype = args[0]
			name = args[1]
			if doctype == "Sales Invoice":
				WORLD.si_loads += 1
				if WORLD.swap_second_load and WORLD.si_loads >= 2:
					name = WORLD.swap_to
			stored = WORLD.store.get(doctype, {}).get(name)
			if stored is None:
				raise frappe_mod.DoesNotExistError
			return materialize(stored)
		if args and isinstance(args[0], dict):
			return materialize(args[0])
		raise ValueError("Unsupported get_doc arguments")

	frappe_mod.get_doc = get_doc

	def _match(row, filters):
		if not filters:
			return True
		for key, expected in filters.items():
			value = row.get(key)
			if isinstance(expected, (list, tuple)) and expected and expected[0] == "in":
				options = expected[1]
				if value not in options:
					return False
			elif value != expected:
				return False
		return True

	def get_all(doctype, filters=None, fields=None, order_by=None, limit_page_length=None, **kwargs):
		rows = [copy.deepcopy(row) for row in WORLD.store.get(doctype, {}).values()]
		rows = [row for row in rows if _match(row, filters)]
		if order_by:
			parts = order_by.split()
			field = parts[0]
			descending = len(parts) > 1 and parts[1].lower().startswith("desc")
			rows.sort(key=lambda row: row.get(field) or "", reverse=descending)
		if limit_page_length:
			rows = rows[:limit_page_length]
		if fields and fields != ["*"]:
			return [{field: row.get(field) for field in fields} for row in rows]
		return rows

	def get_value(doctype, name, fieldname, **kwargs):
		if isinstance(name, dict):
			for row in WORLD.store.get(doctype, {}).values():
				if _match(row, name):
					if isinstance(fieldname, str):
						return row.get(fieldname)
					return [row.get(field) for field in fieldname]
			return None
		row = WORLD.store.get(doctype, {}).get(name)
		if row is None:
			return None
		if isinstance(fieldname, str):
			return row.get(fieldname)
		return [row.get(field) for field in fieldname]

	def exists(doctype, name):
		return name in WORLD.store.get(doctype, {})

	db = types.SimpleNamespace(
		get_all=get_all,
		get_list=get_all,
		get_value=get_value,
		exists=exists,
	)
	frappe_mod.db = db
	frappe_mod.get_all = get_all
	frappe_mod.get_list = get_all
	frappe_mod.get_value = get_value

	document_mod = types.ModuleType("frappe.model.document")
	document_mod.Document = Doc
	model_mod = types.ModuleType("frappe.model")
	model_mod.document = document_mod
	utils_mod = types.ModuleType("frappe.utils")
	utils_mod.flt = lambda value=0, *args, **kwargs: float(value or 0)
	utils_mod.cint = lambda value=0, *args, **kwargs: int(value or 0)
	utils_mod.nowdate = lambda: "2021-03-07"
	utils_mod.getdate = lambda value=None, *args, **kwargs: value
	utils_mod.now_datetime = lambda: "2021-03-07 00:00:00"
	utils_mod.get_datetime_str = lambda value=None: "" if value is None else str(value)
	jobs_mod = types.ModuleType("frappe.utils.background_jobs")

	def enqueue(*args, **kwargs):
		raise AssertionError("submit enqueued work instead of refusing")

	jobs_mod.enqueue = enqueue
	utils_mod.background_jobs = jobs_mod

	party_mod = types.ModuleType("erpnext.accounts.party")
	party_mod.get_party_account = lambda *args, **kwargs: None
	accounts_mod = types.ModuleType("erpnext.accounts")
	accounts_mod.party = party_mod
	item_details_mod = types.ModuleType("erpnext.stock.get_item_details")
	item_details_mod.get_item_details = lambda *args, **kwargs: {}
	stock_mod = types.ModuleType("erpnext.stock")
	stock_mod.get_item_details = item_details_mod
	erpnext_mod = types.ModuleType("erpnext")
	erpnext_mod.accounts = accounts_mod
	erpnext_mod.stock = stock_mod

	sys.modules["frappe"] = frappe_mod
	sys.modules["frappe.model"] = model_mod
	sys.modules["frappe.model.document"] = document_mod
	sys.modules["frappe.utils"] = utils_mod
	sys.modules["frappe.utils.background_jobs"] = jobs_mod
	sys.modules["erpnext"] = erpnext_mod
	sys.modules["erpnext.accounts"] = accounts_mod
	sys.modules["erpnext.accounts.party"] = party_mod
	sys.modules["erpnext.stock"] = stock_mod
	sys.modules["erpnext.stock.get_item_details"] = item_details_mod


def freeze(value):
	if isinstance(value, types.SimpleNamespace):
		return {key: freeze(item) for key, item in vars(value).items()}
	if isinstance(value, list):
		return [freeze(item) for item in value]
	if isinstance(value, dict):
		return {key: freeze(item) for key, item in value.items()}
	return value


class World(object):
	def __init__(self):
		self.reset()

	def reset(self):
		self.store = {
			"Sales Invoice": {},
			"POS Opening Shift": {},
			"POS Profile": {},
		}
		self.roles = {}
		self.persisted = []
		self.si_loads = 0
		self.swap_second_load = False
		self.swap_to = None
		self.seq = 0
		self.invocations = []

	def persist(self, doc):
		record = {}
		for key, value in doc.__dict__.items():
			if key in ("flags", "load_token") or key.startswith("_"):
				continue
			record[key] = freeze(value)
		self.store[record["doctype"]][record["name"]] = record
		self.persisted.append({
			"doctype": record["doctype"],
			"name": record["name"],
			"ignore_permissions": bool(doc.flags.ignore_permissions),
			"load_token": doc.load_token,
		})

	def next_token_marker(self):
		return None


WORLD = World()
_install_frappe_stub()

import frappe  # noqa: E402
from posawesome.posawesome.api import posapp  # noqa: E402


CASHIER = "cashier@example.com"
OTHER = "other@example.com"
CLERK = "clerk@example.com"
WRITER = "writer@example.com"

SHIFT_OWNER = "SHIFT-OWNER"
SHIFT_OTHER = "SHIFT-OTHER"
SHIFT_CLERK = "SHIFT-CLERK"

VICTIM = "ACC-SINV-VICTIM"
OWN = "ACC-SINV-OWN"
OWNED_OTHER_SHIFT = "ACC-SINV-OWNED-OTHER-SHIFT"
SHIFT_NOT_OWNER = "ACC-SINV-SHIFT-NOT-OWNER"
CLERK_DRAFT = "ACC-SINV-CLERK"
SUBMITTED = "ACC-SINV-SUBMITTED"


def _invoice(name, customer, shift, owner, docstatus=0):
	return {
		"doctype": "Sales Invoice",
		"name": name,
		"customer": customer,
		"items": [{"item_code": "ITEM-REAL", "qty": 1, "rate": 80, "uom": "Nos"}],
		"discount_amount": 0,
		"docstatus": docstatus,
		"company": "Wind Power",
		"grand_total": 80,
		"pos_profile": "POS-1",
		"posa_pos_opening_shift": shift,
		"owner": owner,
		"payments": [{"mode_of_payment": "Cash", "amount": 80, "default": 1}],
		"is_return": 0,
		"posa_is_printed": 0,
		"due_date": "2021-03-07",
	}


def _shift(name, user, status="Open", when="2021-03-07 12:00:00"):
	return {
		"doctype": "POS Opening Shift",
		"name": name,
		"user": user,
		"status": status,
		"docstatus": 1,
		"pos_closing_shift": "",
		"pos_profile": "POS-1",
		"period_start_date": when,
	}


def seed():
	WORLD.reset()
	WORLD.roles = {
		CASHIER: ["Accounts User", "All", "Guest"],
		OTHER: ["Accounts User", "All", "Guest"],
		CLERK: ["Employee", "All", "Guest"],
		WRITER: ["Accounts User", "All", "Guest"],
	}
	invoices = [
		_invoice(VICTIM, "Real Customer", SHIFT_OTHER, OTHER),
		_invoice(OWN, "Own Customer", SHIFT_OWNER, CASHIER),
		_invoice(OWNED_OTHER_SHIFT, "Owned Elsewhere", SHIFT_OTHER, CASHIER),
		_invoice(SHIFT_NOT_OWNER, "Shift Mate", SHIFT_OWNER, OTHER),
		_invoice(CLERK_DRAFT, "Clerk Customer", SHIFT_CLERK, CLERK),
		_invoice(SUBMITTED, "Submitted Customer", SHIFT_OWNER, CASHIER, docstatus=1),
	]
	for invoice in invoices:
		WORLD.store["Sales Invoice"][invoice["name"]] = invoice
	for shift in (
		_shift(SHIFT_OWNER, CASHIER),
		_shift(SHIFT_OTHER, OTHER, when="2021-03-07 09:00:00"),
		_shift(SHIFT_CLERK, CLERK, when="2021-03-07 08:00:00"),
		_shift("SHIFT-CLOSED", CASHIER, status="Closed", when="2021-03-06 08:00:00"),
	):
		WORLD.store["POS Opening Shift"][shift["name"]] = shift
	WORLD.store["POS Profile"]["POS-1"] = {
		"doctype": "POS Profile",
		"name": "POS-1",
		"posa_allow_submissions_in_background_job": 0,
	}


def call_method(method, user, form):
	"""Dispatch one whitelisted method the way Frappe v13.0.0 does.

	frappe/app.py routes /api/method to frappe.api.handle, which sets cmd and
	calls frappe.handler.handle. handler.execute_cmd checks is_whitelisted and
	then frappe.call. is_whitelisted (handler.py:78-93) allows every non-Guest
	session through and does not check DocType permissions. frappe.call
	(frappe/__init__.py:1138-1166) drops ignore_permissions and flags so the
	request cannot set that bypass itself.
	"""
	if frappe.session.user == "Guest" or user == "Guest":
		frappe.session.user = "Guest"
	else:
		frappe.session.user = user
	if user == "Guest":
		if method not in frappe.guest_methods:
			frappe.throw("Not permitted", frappe.PermissionError)
	elif method not in frappe.whitelisted:
		frappe.throw("Not permitted", frappe.PermissionError)
	WORLD.invocations.append(method.__name__)
	WORLD.si_loads = 0
	spec = inspect.getfullargspec(method)
	newargs = {}
	for key, value in form.items():
		if key in spec.args or spec.varkw:
			newargs[key] = value
	newargs.pop("ignore_permissions", None)
	newargs.pop("flags", None)
	return method(**newargs)


class FlipName(dict):
	"""Dict whose name reads as `first` once and `second` after that.

	Iteration still yields the stored name, matching a document built from the
	original payload. A second data.get('name') or data['name'] sees the other id.
	"""

	def __init__(self, data, first, second):
		super(FlipName, self).__init__(data)
		self.first = first
		self.second = second
		self.reads = 0

	def _name(self):
		self.reads += 1
		if self.reads == 1:
			return self.first
		return self.second

	def get(self, key, default=None):
		if key == "name":
			return self._name()
		return super(FlipName, self).get(key, default)

	def __getitem__(self, key):
		if key == "name":
			return self._name()
		return super(FlipName, self).__getitem__(key)


def _request(name=None, shift=None, include_name=True):
	body = {
		"doctype": "Sales Invoice",
		"customer": "Hacked Customer",
		"discount_amount": 25,
		"items": [{"item_code": "ITEM-HACK", "qty": 3, "rate": 1, "uom": "Nos"}],
		"company": "Evil Co",
		"docstatus": 1,
		"grand_total": 0.01,
		"posa_pos_opening_shift": shift or SHIFT_OTHER,
		"loyalty_amount": 0,
		"payments": [{"mode_of_payment": "Cash", "amount": 1}],
		"due_date": "2021-04-01",
		"is_return": 0,
		"pos_profile": "POS-1",
		"total": 1,
	}
	if include_name:
		body["name"] = name
	return json.dumps(body)


class TestDraftInvoiceAuthorization(unittest.TestCase):
	def setUp(self):
		seed()
		self.before = copy.deepcopy(WORLD.store["Sales Invoice"])
		frappe.session.user = "Guest"
		frappe.flags.ignore_account_permission = False

	def assert_unchanged(self, name):
		self.assertEqual(self.before[name], WORLD.store["Sales Invoice"][name])

	def assert_saved_without_permission_bypass(self):
		self.assertTrue(WORLD.persisted, "expected the authorized draft to be saved")
		for row in WORLD.persisted:
			self.assertFalse(
				row["ignore_permissions"],
				"save ran with ignore_permissions set",
			)

	def _update(self, user, name, shift=None):
		return call_method(
			posapp.update_invoice,
			user,
			{
				"cmd": "posawesome.posawesome.api.posapp.update_invoice",
				"data": _request(name, shift=shift),
				"ignore_permissions": True,
			},
		)

	def test_guest_is_stopped_before_update_invoice(self):
		with self.assertRaises(frappe.PermissionError):
			self._update("Guest", VICTIM)
		self.assertEqual(WORLD.invocations, [])
		self.assert_unchanged(VICTIM)

	def test_signed_in_user_without_write_cannot_update_own_shift_draft(self):
		# Clerk can sign in and owns SHIFT-CLERK, but Employee has no Sales Invoice write.
		with self.assertRaises(frappe.PermissionError):
			self._update(CLERK, CLERK_DRAFT, shift=SHIFT_CLERK)
		self.assert_unchanged(CLERK_DRAFT)
		self.assertEqual(WORLD.persisted, [])

	def test_write_permission_does_not_cover_another_open_shift(self):
		with self.assertRaises(frappe.PermissionError):
			self._update(CASHIER, VICTIM)
		self.assert_unchanged(VICTIM)
		self.assertEqual(WORLD.persisted, [])

	def test_document_owner_cannot_update_a_draft_on_another_shift(self):
		with self.assertRaises(frappe.PermissionError):
			self._update(CASHIER, OWNED_OTHER_SHIFT)
		self.assert_unchanged(OWNED_OTHER_SHIFT)
		self.assertEqual(WORLD.persisted, [])

	def test_write_without_an_open_shift_cannot_update_a_draft(self):
		with self.assertRaises(frappe.PermissionError):
			self._update(WRITER, OWN)
		self.assert_unchanged(OWN)
		self.assertEqual(WORLD.persisted, [])

	def test_shift_holder_with_write_can_update_allowlisted_fields(self):
		self._update(CASHIER, SHIFT_NOT_OWNER)
		saved = WORLD.store["Sales Invoice"][SHIFT_NOT_OWNER]
		self.assertEqual(saved["customer"], "Hacked Customer")
		self.assertEqual(saved["discount_amount"], 25)
		self.assertEqual(saved["items"][0]["item_code"], "ITEM-HACK")
		self.assertEqual(saved["items"][0]["qty"], 3)
		self.assertEqual(saved["items"][0]["rate"], 1)
		self.assertEqual(saved["docstatus"], 0)
		self.assertEqual(saved["company"], "Wind Power")
		self.assertEqual(saved["grand_total"], 80)
		self.assertEqual(saved["posa_pos_opening_shift"], SHIFT_OWNER)
		self.assertEqual(saved["owner"], OTHER)
		self.assert_saved_without_permission_bypass()

	def test_submitted_invoice_is_not_rewritten(self):
		with self.assertRaises((frappe.PermissionError, frappe.UpdateAfterSubmitError)):
			self._update(CASHIER, SUBMITTED)
		self.assert_unchanged(SUBMITTED)

	def test_second_load_is_not_the_document_that_gets_updated(self):
		WORLD.swap_second_load = True
		WORLD.swap_to = VICTIM
		try:
			self._update(CASHIER, OWN)
		except frappe.PermissionError:
			pass
		self.assert_unchanged(VICTIM)
		for row in WORLD.persisted:
			self.assertNotEqual(row["name"], VICTIM)

	def test_reread_invoice_name_cannot_redirect_the_update(self):
		original_loads = posapp.json.loads

		def loads(raw):
			return FlipName(original_loads(raw), first=OWN, second=VICTIM)

		posapp.json.loads = loads
		try:
			try:
				self._update(CASHIER, OWN)
			except frappe.PermissionError:
				pass
		finally:
			posapp.json.loads = original_loads
		self.assert_unchanged(VICTIM)
		for row in WORLD.persisted:
			self.assertNotEqual(row["name"], VICTIM)

	def _submit(self, user, name):
		return call_method(
			posapp.submit_invoice,
			user,
			{
				"cmd": "posawesome.posawesome.api.posapp.submit_invoice",
				"data": _request(name),
				"ignore_permissions": True,
			},
		)

	def test_user_without_submit_permission_cannot_submit_a_draft(self):
		with self.assertRaises(frappe.PermissionError):
			self._submit(CLERK, CLERK_DRAFT)
		self.assert_unchanged(CLERK_DRAFT)
		self.assertEqual(WORLD.persisted, [])

	def test_submit_does_not_post_another_shifts_draft(self):
		with self.assertRaises(frappe.PermissionError):
			self._submit(CASHIER, VICTIM)
		self.assert_unchanged(VICTIM)
		self.assertEqual(self.before[VICTIM]["docstatus"], 0)
		self.assertEqual(WORLD.store["Sales Invoice"][VICTIM]["docstatus"], 0)
		self.assertEqual(WORLD.persisted, [])

	def test_shift_holder_can_submit_without_permission_bypass(self):
		result = self._submit(CASHIER, OWN)
		saved = WORLD.store["Sales Invoice"][OWN]
		self.assertEqual(saved["docstatus"], 1)
		self.assertEqual(saved["payments"][0]["amount"], 1)
		self.assertEqual(result["name"], OWN)
		self.assert_saved_without_permission_bypass()
		self.assert_unchanged(VICTIM)

	def test_second_load_is_not_submitted(self):
		WORLD.swap_second_load = True
		WORLD.swap_to = VICTIM
		try:
			self._submit(CASHIER, OWN)
		except frappe.PermissionError:
			pass
		self.assertEqual(WORLD.store["Sales Invoice"][VICTIM]["docstatus"], 0)
		self.assert_unchanged(VICTIM)

	def _save_draft(self, user, name=None, include_name=True, shift=None):
		return call_method(
			posapp.save_draft_invoice,
			user,
			{
				"cmd": "posawesome.posawesome.api.posapp.save_draft_invoice",
				"data": _request(name, shift=shift, include_name=include_name),
				"ignore_permissions": True,
			},
		)

	def test_save_draft_cannot_overwrite_an_invoice_on_another_shift(self):
		with self.assertRaises(frappe.PermissionError):
			self._save_draft(CASHIER, VICTIM)
		self.assert_unchanged(VICTIM)
		self.assertEqual(WORLD.persisted, [])

	def test_save_draft_cannot_overwrite_by_name_without_write_permission(self):
		with self.assertRaises(frappe.PermissionError):
			self._save_draft(CLERK, CLERK_DRAFT, shift=SHIFT_CLERK)
		self.assert_unchanged(CLERK_DRAFT)
		self.assertEqual(WORLD.persisted, [])

	def test_save_draft_create_requires_create_permission(self):
		names = set(WORLD.store["Sales Invoice"])
		with self.assertRaises(frappe.PermissionError):
			self._save_draft(CLERK, include_name=False, shift=SHIFT_CLERK)
		self.assertEqual(set(WORLD.store["Sales Invoice"]), names)

	def test_new_draft_stays_on_the_caller_open_shift(self):
		names = set(WORLD.store["Sales Invoice"])
		try:
			self._save_draft(CASHIER, include_name=False, shift=SHIFT_OTHER)
		except frappe.PermissionError:
			self.assertEqual(set(WORLD.store["Sales Invoice"]), names)
			return
		created = set(WORLD.store["Sales Invoice"]) - names
		self.assertEqual(len(created), 1)
		saved = WORLD.store["Sales Invoice"][created.pop()]
		self.assertEqual(saved["posa_pos_opening_shift"], SHIFT_OWNER)
		self.assertEqual(saved["customer"], "Hacked Customer")
		self.assert_saved_without_permission_bypass()

	def test_save_draft_name_reread_cannot_overwrite_another_invoice(self):
		original_loads = posapp.json.loads

		def loads(raw):
			return FlipName(original_loads(raw), first=OWN, second=VICTIM)

		posapp.json.loads = loads
		try:
			try:
				self._save_draft(CASHIER, OWN)
			except frappe.PermissionError:
				pass
		finally:
			posapp.json.loads = original_loads
		self.assert_unchanged(VICTIM)
		for row in WORLD.persisted:
			self.assertNotEqual(row["name"], VICTIM)


if __name__ == "__main__":
	unittest.main()
