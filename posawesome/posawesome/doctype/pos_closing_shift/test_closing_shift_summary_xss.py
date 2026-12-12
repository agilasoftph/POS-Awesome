# -*- coding: utf-8 -*-
# Copyright (c) 2020, Youssef Restom and Contributors
# See license.txt
"""Closing-shift summary must not treat stored names as HTML.

These tests fail while payment and account names are written into the summary
unescaped. They pass once those values are escaped before the desk inserts the
summary with jQuery's html() method.

Run from the repository root (the app package imports frappe, so run the file):

  python3 posawesome/posawesome/doctype/pos_closing_shift/test_closing_shift_summary_xss.py

Requires Jinja2 (Frappe v13 pins Jinja2==2.11.3; 2.10.3 on v12). The environment
is constructed with autoescape=False, which is what frappe.utils.jinja.get_jenv
does on those versions.
"""
from __future__ import unicode_literals

import json
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path

from jinja2 import DebugUndefined
from jinja2.sandbox import SandboxedEnvironment


# Document names are varchar(140) in Frappe (database.py VARCHAR_LEN and
# STANDARD_VARCHAR_COLUMNS). Payloads must fit that column.
NAME_LIMIT = 140

# Tags the summary template itself emits. Anything else came from a field value.
TEMPLATE_TAGS = {
	"div",
	"h6",
	"table",
	"thead",
	"tbody",
	"tr",
	"th",
	"td",
}

PAYMENT_NAME = '{"p":"<img src=x onerror=alert(1)>"}'
ACCOUNT_NAME = '{"a":"<script>alert(1)</script>"}'


def validate_name(name):
	"""Frappe v12 and v13 naming.validate_name special-character check.

	Source: frappe/model/naming.py validate_name, special_characters = "<>",
	at frappe 57e3c889 (v12, 2021-03-05) and ae360132 (v13, 2021-03-07).
	"""
	special_characters = "<>"
	if re.findall("[{0}]+".format(special_characters), name):
		message = ", ".join("'{0}'".format(c) for c in special_characters)
		raise NameError(
			"Name cannot contain special characters like {0}".format(message)
		)
	return name


def is_json(text):
	"""frappe/utils/html_utils.py is_json at frappe ae360132 (v13)."""
	try:
		json.loads(text)
	except ValueError:
		return False
	else:
		return True


def name_stored_by_v13_insert(newname):
	"""Name left after Document.set_new_name and sanitize_html on insert.

	Frappe v13 document.py set_new_name (ae360132, lines 414-417) assigns
	__newname and returns before naming.validate_name. _sanitize_content then
	calls sanitize_html, which returns JSON text unchanged
	(html_utils.py is_json branch, lines 66-67).
	"""
	if not newname:
		raise AssertionError("empty name")
	name = newname
	if is_json(name):
		return name
	raise AssertionError("payload must take the JSON sanitizer short-circuit")


class _MarkupCollector(HTMLParser):
	def __init__(self):
		HTMLParser.__init__(self)
		self.tags = []
		self.event_attrs = []
		self.text = []

	def handle_starttag(self, tag, attrs):
		tag = tag.lower()
		self.tags.append(tag)
		for key, value in attrs:
			if key.lower().startswith("on"):
				self.event_attrs.append((tag, key.lower(), value))

	def handle_data(self, data):
		self.text.append(data)


def _render_summary(payment_name, account_name):
	"""Render closing_shift_details.html the way frappe.render_template does.

	get_jenv builds SandboxedEnvironment(undefined=DebugUndefined) and does not
	pass autoescape. Jinja2 2.11.3 (Frappe v13 requirements.txt) and 2.10.3
	(Frappe v12) default autoescape to False. render_template loads a path that
	ends in .html through get_template().render().
	"""
	template_dir = Path(__file__).resolve().parent
	env = SandboxedEnvironment(
		loader=__import__("jinja2").FileSystemLoader(str(template_dir)),
		undefined=DebugUndefined,
		autoescape=False,
	)

	def fmt_money(amount, currency=None):
		# Numeric amounts only. Currency symbols are a System Manager field and
		# are not part of this path.
		return "{0}".format(amount)

	class _Utils(object):
		pass

	class _Frappe(object):
		pass

	utils = _Utils()
	utils.fmt_money = fmt_money
	frappe_ns = _Frappe()
	frappe_ns.utils = utils
	env.globals["_"] = lambda text: text
	env.globals["frappe"] = frappe_ns

	data = {
		"grand_total": 10,
		"net_total": 8,
		"total_quantity": 1,
		"payment_reconciliation": [
			{
				"mode_of_payment": payment_name,
				"expected_amount": 10,
				"opening_amount": 0,
			}
		],
		"taxes": [
			{
				"account_head": account_name,
				"rate": 5,
				"amount": 1,
			}
		],
	}
	template = env.get_template("closing_shift_details.html")
	return template.render({"data": data, "currency": "USD"})


class TestClosingShiftSummaryXSS(unittest.TestCase):
	def test_markup_names_fit_and_survive_v13_insert(self):
		for stored in (PAYMENT_NAME, ACCOUNT_NAME):
			self.assertLessEqual(len(stored), NAME_LIMIT)
			with self.assertRaises(NameError):
				validate_name(stored)
			self.assertEqual(name_stored_by_v13_insert(stored), stored)

	def test_summary_renders_stored_names_as_text(self):
		payment_name = name_stored_by_v13_insert(PAYMENT_NAME)
		account_name = name_stored_by_v13_insert(ACCOUNT_NAME)
		html = _render_summary(payment_name, account_name)

		collector = _MarkupCollector()
		collector.feed(html)
		collector.close()

		extra_tags = [tag for tag in collector.tags if tag not in TEMPLATE_TAGS]
		text = "".join(collector.text)
		self.assertFalse(
			extra_tags,
			"summary introduced tags from stored names: {0}\n{1}".format(
				extra_tags, html
			),
		)
		self.assertFalse(
			collector.event_attrs,
			"summary introduced event handler attributes: {0}".format(
				collector.event_attrs
			),
		)
		self.assertNotIn("<img", html.lower())
		self.assertNotIn("<script", html.lower())
		self.assertIn("onerror", text)
		self.assertIn("alert(1)", text)
		self.assertIn(payment_name, text)
		self.assertIn(account_name, text)


if __name__ == "__main__":
	unittest.main()
