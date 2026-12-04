The `application_client` directory contains the minimalist python client for crafting and sending APDUs to the application.

The `standalone` directory contains the functional tests of the application. They start with the application already running, on its home screen.

The `vectors` directory holds the payloads the functional tests and `host-tests` both replay. `sign_docs.json` is written by `tools/vectors`: 18 transactions rendered and signed by gno v1.8.0, two sign-data documents that the tool renders itself and gno signs, and the keys gno derives for a few paths. `fingerprints.json` holds the package fingerprint of each vector that carries a package.
