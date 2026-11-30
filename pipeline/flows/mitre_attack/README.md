# MITRE ATT&CK

## Design

In the bronze layer:

- Partition STIX 2 bundles by object type (e.g. `x-mitre-tactic`, `attack-pattern`, `intrusion-set`, etc.)

In the silver layer:

- Create tables for objects<sub>1</sub> and relationships<sub>2</sub> in a relational format<sub>3</sub>.

In the gold layer:

- Create tables for objects and relationships
- Create bridge tables to track multi-hop relationships (e.g. 3-way relationships between tactics, techniques, and tools).
- Build Excel workbooks

<sub>1. Objects can contain references to other objects, including in lists (e.g. `x_mitre_analytic_refs` in `x-mitre-detection-strategy` objects).</sub>

<sub>2. Relationships in the silver layer are limited to relationships provided through `relationship` objects or embedded object references (e.g. `x-mitre-detection-strategy` objects reference `x-mitre-analytic` objects through the `x_mitre_analytic_refs` property).</sub>

<sub>3. The relational format isn't very strict, and focuses on maximizing simplicity, usability, and flexibility rather than strictly conforming to a design standard. The data should be easy to use by different audiences in different ways.</sub>

