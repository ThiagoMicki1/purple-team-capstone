# Phase 4 fixture patch review

**Status:** The owner selected “Approve both fixture patches” on the separate Phase 4 review prompt. Both diffs were applied after saving the pre-fix evidence.

The cases are project-owned recorder fixtures. Juice Shop supplies the separate ordinary-use integration checks. The fixture records are inspected as data without opening a database connection or rendering any content in a browser.

## PT-SQLI-001 inventory name binding

The inventory fixture creates a fixed database call description with one placeholder and an empty bindings tuple. The independent recorder check expects the name in a separate binding and the query text to remain unchanged.

Proposed patch to [inventory_fixture.py](../../lab/checks/inventory_fixture.py):

~~~diff
 def describe_lookup(name):
-    return ("SELECT sku FROM inventory WHERE name = ?", ())
+    return ("SELECT sku FROM inventory WHERE name = ?", (name,))
~~~

## PT-XSS-001 display text escaping

The display fixture places ordinary text directly into an HTML text record. The recorder checks the encoded representation of angle brackets and ampersands in an HTML text context.

Proposed patch to [display_fixture.py](../../lab/checks/display_fixture.py):

~~~diff
+from html import escape
+
+
 def describe_text(message):
-    return ("html-text", message)
+    return ("html-text", escape(message, quote=False))
~~~

The reviewed source digests are recorded in [approved-revisions.json](../../lab/checks/approved-revisions.json). The check runner hashes UTF-8 source with normalized line endings and compares each retest revision with this record.
