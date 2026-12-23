# Velociraptor: collection, investigation and export

Use the official documentation for the version deployed in your environment; the exact GUI layout may vary.

## 1. Prepare the analysis workstation

Install Velociraptor on an approved, separate analysis workstation using the [official deployment documentation](https://docs.velociraptor.app/docs/deployment/). Obtain trusted builds from the official release channel and verify them according to your organization's software verification process. Keep the workstation access-controlled and ensure adequate storage.

## 2. Prepare an offline collection

Follow the [official Offline Collector Builder walkthrough](https://docs.velociraptor.app/docs/deployment/offline_collections/building/). In the GUI, open the offline collector builder and choose the platform and approved collection scope. Choose artifacts appropriate to the incident and privacy requirements; validate the configuration in a synthetic lab first. Prepare everything required by the chosen collection before disconnecting. Use the organization's approved encryption and transfer process.

## 3. Handle the isolated machine

A completely disconnected endpoint cannot communicate with the server. An authorized technician transfers the prepared collector through an approved physical or controlled incident-response channel, and carries out the approved acquisition locally according to the Velociraptor guide and incident plan. Do not lift isolation or bypass endpoint controls. The collection container is a ZIP; preserve it as evidence, record its SHA-256 and custody information, and transfer through an authorized mechanism. Document tool versions, scope, acquisition time, operator, destination and errors. If media transfer is prohibited, use the organization's approved acquisition workflow.

## 4. Investigate and export

Follow [Working With Offline Collection Data](https://docs.velociraptor.app/docs/deployment/offline_collections/collection_data/) to import a collection into your isolated Velociraptor server when needed. The official workflow uses Server.Utils.ImportCollection with a container accessible on the server. Validate the returned collection status and review results in Velociraptor.

Export a collection of the structured artifact results for reporting. Velociraptor uses a standardized ZIP structure with structured files under results/. See the [official collection documentation](https://docs.velociraptor.app/docs/deployment/offline_collections/) and [CLI collection export description](https://docs.velociraptor.app/blog/2026/2026-03-21-cli/). If the original is encrypted, preserve it and create an authorized unencrypted analysis export in the protected workspace; do not expose unencrypted evidence outside that boundary.

## 5. Generate a report

Follow the [repository installation and import instructions](../README.md). Provide the ZIP containing results/ JSON, JSONL or CSV files. The reporting workspace does not need access to the investigated endpoint or the Velociraptor server. It never uploads evidence.
