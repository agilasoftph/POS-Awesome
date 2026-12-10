# -*- coding: utf-8 -*-
# Copyright (c) 2020, Youssef Restom and Contributors
# See license.txt
"""Item search must not let the caller turn an item group into SQL.

These tests call posawesome.posawesome.api.posapp.get_items. They fail while a
caller-supplied item group that is not an Item Group is concatenated into the
statement. They pass once that value can no longer change which rows come back.
"""

from __future__ import unicode_literals

import json
import sqlite3
import sys
import types
import unittest


MARKER = "AUTHRECORD-MARKER"
OTHER_MARKER = "OTHER-MARKER"


class AttrDict(dict):
	def __getattr__(self, key):
		try:
			return self[key]
		except KeyError:
			raise AttributeError(key)


class Database(object):
	"""Execute statements the way Frappe's Database.sql does when values is empty.

	frappe.database.database.Database.sql calls cursor.execute(query) with the
	query string alone when no bind values are passed, and cursor.execute(query, values)
	when they are. Rows requested with as_dict are zipped with cursor.description,
	matching Database.fetch_as_dict.
	"""

	def __init__(self, connection):
		self.connection = connection

	def sql(self, query, values=(), as_dict=0, **kwargs):
		cursor = self.connection.cursor()
		if values != ():
			cursor.execute(query, values)
		else:
			cursor.execute(query)
		if cursor.description is None:
			return ()
		if as_dict:
			keys = [column[0] for column in cursor.description]
			return [AttrDict(zip(keys, row)) for row in cursor.fetchall()]
		return cursor.fetchall()

	def exists(self, dt, dn=None, cache=False):
		# Mirrors Database.exists -> get_value for a document name: the name is a
		# bound parameter, and a missing row returns a falsy result.
		if isinstance(dt, str) and dt != "DocType" and dt == dn:
			return True
		try:
			row = self.sql(
				"select `name` from `tabItem Group` where `name` = ?",
				(dn,),
			)
		except Exception:
			return None
		return row[0][0] if row else None


def install_stubs(database):
	frappe = types.ModuleType("frappe")
	frappe.whitelist = lambda allow_guest=False, xss_safe=False, methods=None: (lambda fn: fn)
	frappe._ = lambda text: text
	frappe.db = database
	frappe.get_all = lambda *args, **kwargs: []
	frappe.session = AttrDict(user="cashier@example.com")
	frappe.publish_realtime = lambda *args, **kwargs: None

	model = types.ModuleType("frappe.model")
	document = types.ModuleType("frappe.model.document")

	class Document(object):
		pass

	document.Document = Document
	model.document = document

	utils = types.ModuleType("frappe.utils")
	utils.getdate = lambda *args, **kwargs: None
	utils.now_datetime = lambda *args, **kwargs: None
	utils.nowdate = lambda *args, **kwargs: None
	utils.flt = lambda value, *args, **kwargs: value
	utils.cint = lambda value=0, *args, **kwargs: value
	utils.get_datetime_str = lambda *args, **kwargs: ""
	background = types.ModuleType("frappe.utils.background_jobs")
	background.enqueue = lambda *args, **kwargs: None
	utils.background_jobs = background

	erpnext = types.ModuleType("erpnext")
	accounts = types.ModuleType("erpnext.accounts")
	party = types.ModuleType("erpnext.accounts.party")
	party.get_party_account = lambda *args, **kwargs: None
	accounts.party = party
	stock = types.ModuleType("erpnext.stock")
	details = types.ModuleType("erpnext.stock.get_item_details")
	details.get_item_details = lambda *args, **kwargs: None
	stock.get_item_details = details

	modules = {
		"frappe": frappe,
		"frappe.model": model,
		"frappe.model.document": document,
		"frappe.utils": utils,
		"frappe.utils.background_jobs": background,
		"erpnext": erpnext,
		"erpnext.accounts": accounts,
		"erpnext.accounts.party": party,
		"erpnext.stock": stock,
		"erpnext.stock.get_item_details": details,
	}
	for name, module in modules.items():
		sys.modules[name] = module


def unknown_group(marker):
	"""Item group text that is not an Item Group name.

	get_root_of formats this into the backticked table name. The SELECT returns
	a fragment that the item query then formats inside single quotes. The
	fragment is true only when __Auth contains this marker.
	"""
	fragment = (
		"x' OR EXISTS(SELECT 1 FROM `__Auth` WHERE password='%s') -- " % marker
	)
	literal = "'" + fragment.replace("'", "''") + "'"
	return (
		"Item Group` t1 WHERE 0 UNION SELECT "
		+ literal
		+ " FROM `tabItem Group` t2 JOIN `tabItem Group` t1 ON 1=1 WHERE 1=1 OR 0*\n-- "
	)


class TestItemGroupSqlInjection(unittest.TestCase):
	def setUp(self):
		self.connection = sqlite3.connect(":memory:")
		cursor = self.connection.cursor()
		cursor.execute(
			"""
			CREATE TABLE `tabItem` (
				name TEXT, item_name TEXT, description TEXT, stock_uom TEXT, image TEXT,
				is_stock_item INT, has_variants INT, variant_of TEXT, item_group TEXT,
				idx INT, has_batch_no INT, has_serial_no INT, disabled INT,
				is_sales_item INT, is_fixed_asset INT
			)
			"""
		)
		cursor.execute(
			"""
			INSERT INTO `tabItem`
				(name, item_name, description, stock_uom, is_stock_item, has_variants,
				 item_group, idx, has_batch_no, has_serial_no, disabled, is_sales_item,
				 is_fixed_asset)
			VALUES
				('ITEM-1', 'Widget', 'd', 'Nos', 1, 0, 'Products', 1, 0, 0, 0, 1, 0)
			"""
		)
		cursor.execute(
			"CREATE TABLE `tabItem Group` (name TEXT, lft INT, rgt INT)"
		)
		cursor.execute(
			"INSERT INTO `tabItem Group` VALUES ('All Item Groups', 1, 4), ('Products', 2, 3)"
		)
		# Same columns as MariaDBDatabase.create_auth_table. The value is a placeholder.
		cursor.execute(
			"""
			CREATE TABLE `__Auth` (
				doctype TEXT NOT NULL,
				name TEXT NOT NULL,
				fieldname TEXT NOT NULL,
				password TEXT NOT NULL,
				encrypted INT NOT NULL DEFAULT 0
			)
			"""
		)
		cursor.execute(
			"INSERT INTO `__Auth` VALUES ('User', 'cashier', 'password', ?, 0)",
			(MARKER,),
		)
		self.database = Database(self.connection)
		install_stubs(self.database)
		sys.modules.pop("posawesome.posawesome.api.posapp", None)
		sys.modules.pop("posawesome", None)
		sys.modules.pop("posawesome.posawesome", None)
		sys.modules.pop("posawesome.posawesome.api", None)
		from posawesome.posawesome.api.posapp import get_items

		self.get_items = get_items

	def tearDown(self):
		self.connection.close()

	def search(self, item_group):
		profile = json.dumps(
			{
				"selling_price_list": "Standard Selling",
				"currency": "USD",
				"item_groups": [{"item_group": item_group}],
			}
		)
		try:
			result = self.get_items(profile)
		except Exception as exc:
			self.assertNotIn(MARKER, str(exc))
			return ("error", type(exc).__name__)
		rendered = json.dumps(result, default=str, sort_keys=True)
		self.assertNotIn(MARKER, rendered)
		return ("ok", rendered)

	def test_existing_item_group_returns_its_items(self):
		outcome, rendered = self.search("Products")
		self.assertEqual(outcome, "ok")
		self.assertIn("ITEM-1", rendered)
		self.assertNotIn(OTHER_MARKER, rendered)

	def test_unknown_item_group_cannot_choose_rows_from_another_table(self):
		# Two groups that are both absent from Item Group. Only the text sent to
		# the database differs, and only by which __Auth.password value is named.
		# A search that does not interpret that text as SQL returns the same rows
		# for both. One row in __Auth uses MARKER, so a concatenated statement
		# returns the catalog item for MARKER and no rows for OTHER_MARKER.
		matched = self.search(unknown_group(MARKER))
		missed = self.search(unknown_group(OTHER_MARKER))
		self.assertEqual(
			matched,
			missed,
			"Item search results changed with the contents of __Auth.",
		)


if __name__ == "__main__":
	unittest.main()
