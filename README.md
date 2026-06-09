# Wazuh Rule Generator

A static browser UI for generating Wazuh custom XML rules.

## Use

Open `index.html` in a browser.

Features:

- Template-based rule generation
- Automatic field-node generation from pasted JSON or key=value sample logs
- Field, regex, and CDB list match nodes
- Rule quality warnings
- MITRE, group, frequency, timeframe, ignore, and parent rule options
- Copy XML, download XML, export JSON, and import JSON

Generated rules are intended for review before placing them in Wazuh, commonly in:

```text
/var/ossec/etc/rules/local_rules.xml
```

After updating Wazuh rules, restart the manager and test with `wazuh-logtest`.
