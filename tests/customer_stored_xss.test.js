/*
 * Stored XSS in the register customer search.
 *
 * These tests describe the safe behavior. They fail while customer name, id,
 * tax id, email, and mobile are inserted with the HTML renderer.
 *
 * Run:
 *   npm install --no-save vue@2.6.14 vue-template-compiler@2.6.14 jsdom@24
 *   node tests/customer_stored_xss.test.js
 *
 * Vue 2.6 is the Vue release POS Awesome builds against (Frappe package.json
 * depends on vue ^2.6.11). vue-template-compiler compiles v-html to an
 * innerHTML DOM property, and the runtime assigns that property on the element.
 */

const fs = require("fs");
const path = require("path");
const { JSDOM } = require("jsdom");

const dom = new JSDOM(
  '<!doctype html><html><body><div id="app"></div></body></html>',
  { pretendToBeVisual: true }
);
global.window = dom.window;
global.document = dom.window.document;
global.Node = dom.window.Node;
global.HTMLElement = dom.window.HTMLElement;

const compiler = require("vue-template-compiler");
const Vue = require("vue");

const CUSTOMER_VUE = path.join(
  __dirname,
  "../posawesome/public/js/posapp/components/pos/Customer.vue"
);

// Value that Frappe 13 sanitize_html (frappe/utils/html_utils.py, is_json
// short-circuit, commit ae360132bced0827fdde13db1a7af37cda9ba177) returns
// unchanged. It is short enough for a Data field (varchar 140).
const STORED_MARKUP = '{"x":"<img src=x onerror=window.__customer_xss=1>"}';

function itemTemplate(source) {
  const start = source.indexOf("<v-list-item-content>");
  const end =
    source.indexOf("</v-list-item-content>") + "</v-list-item-content>".length;
  if (start < 0 || end < start) {
    throw new Error("customer item template not found");
  }
  return source
    .slice(start, end)
    .replace(/v-list-item-content/g, "div")
    .replace(/v-list-item-title/g, "div")
    .replace(/v-list-item-subtitle/g, "div");
}

function renderCustomerItem(item) {
  const source = fs.readFileSync(CUSTOMER_VUE, "utf8");
  const compiled = compiler.compile(itemTemplate(source));
  if (compiled.errors && compiled.errors.length) {
    throw new Error(compiled.errors.join("\n"));
  }
  const render = new Function(compiled.render);
  const Comp = Vue.extend({
    data: function () {
      return { data: { item: item } };
    },
    render: function () {
      return render.call(this);
    },
  });
  const host = document.createElement("div");
  document.body.appendChild(host);
  const vm = new Vue({
    render: function (h) {
      return h(Comp);
    },
  }).$mount(host);
  return vm.$el;
}

function assertTextOnly(label, item) {
  const el = renderCustomerItem(item);
  const html = el.innerHTML;
  const handlers = el.querySelectorAll(
    "[onerror],[onload],[onclick],[onmouseover],[onfocus]"
  );
  const active = el.querySelectorAll("img, svg, script, iframe, math, a, form");
  if (handlers.length || active.length) {
    console.error("FAIL " + label);
    console.error(html);
    process.exitCode = 1;
    return;
  }
  const text = el.textContent || "";
  const stored = item.customer_name || item.name || item.tax_id || item.email_id || item.mobile_no;
  if (text.indexOf(stored) === -1 && text.indexOf("img") === -1) {
    console.error("FAIL " + label + " dropped the customer field");
    console.error(text);
    process.exitCode = 1;
    return;
  }
  console.log("PASS " + label);
}

const fields = ["customer_name", "name", "tax_id", "email_id", "mobile_no"];
fields.forEach(function (field) {
  const item = {
    customer_name: "Acme",
    name: "CUST-0001",
    tax_id: "",
    email_id: "",
    mobile_no: "",
  };
  item[field] = STORED_MARKUP;
  if (field === "customer_name") {
    item.name = "CUST-0001";
  }
  if (field === "name") {
    item.customer_name = "Acme";
  }
  assertTextOnly(field + " is rendered as text", item);
});

if (process.exitCode) {
  console.error(
    "Customer search parsed stored customer fields as HTML."
  );
} else {
  console.log("customer fields render as text");
}
