// Generated from docs/api/openapi.json. Run pnpm run types:api to update.
export interface paths {
    "/api/certificate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read public CA identity
         * @description Unix uses local socket permissions. TCP requires user or administrator credentials over HTTPS, or explicitly enabled anonymous verified LAN access.
         */
        get: operations["getCertificate"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/certificate/ca.cer": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Download public CA material; 404 when unavailable */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Certificate download */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/pkix-cert": string;
                    };
                };
                /** @description Certificate unavailable */
                404: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content?: never;
                };
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/certificate/ca.mobileconfig": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Download public CA material; 404 when unavailable */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Certificate download */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/x-apple-aspen-config": string;
                    };
                };
                /** @description Certificate unavailable */
                404: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content?: never;
                };
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/certificate/ca.pem": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Download public CA material; 404 when unavailable */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Certificate download */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/x-pem-file": string;
                    };
                };
                /** @description Certificate unavailable */
                404: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content?: never;
                };
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/certificate/tests": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Start a browser CA trust test
         * @description Create a short-lived trust challenge using user access. Requires a direct TCP connection; reverse proxies are rejected. A new temporary leaf proves trust independently of stored exceptions for the management certificate.
         */
        post: operations["startCertificateTest"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/certificate/tests/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Prove browser trust using a fresh TLS handshake
         * @description Read a one-time trust proof over a fresh TLS connection. The unpredictable challenge ID, actual source/destination addresses and initiating Web origin bind the proof to its authorized creation.
         */
        get: operations["verifyCertificateTest"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/clients": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * List active client groups and MAC members
         * @description Management authorization required.
         */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Client groups */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientGroups"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/clients/{name}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                name: components["parameters"]["Name"];
            };
            cookie?: never;
        };
        /**
         * Get a client group
         * @description Management authorization required.
         */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path: {
                    name: components["parameters"]["Name"];
                };
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Client group */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientGroup"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/clients/{name}/impact": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                name: components["parameters"]["Name"];
            };
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Preview membership for a specified MAC
         * @description Management authorization and X-Dae-API: 1 required. Read-only, 64 KiB request limit.
         */
        post: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path: {
                    name: components["parameters"]["Name"];
                };
                cookie?: never;
            };
            requestBody: {
                content: {
                    "application/json": components["schemas"]["ClientImpactRequest"];
                };
            };
            responses: {
                /** @description Membership impact */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientImpact"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/clients/{name}/members/{mac}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Nonzero unicast Ethernet MAC. */
                mac: components["parameters"]["MAC"];
                name: components["parameters"]["Name"];
            };
            cookie?: never;
        };
        get?: never;
        /**
         * Join a group by MAC
         * @description Management authorization, X-Dae-API: 1 and an empty body required. Uses the runtime settings persistence and rollback path.
         */
        put: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path: {
                    /** @description Nonzero unicast Ethernet MAC. */
                    mac: components["parameters"]["MAC"];
                    name: components["parameters"]["Name"];
                };
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Updated group */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientGroup"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        post?: never;
        /**
         * Leave a group by MAC
         * @description Management authorization, X-Dae-API: 1 and an empty body required.
         */
        delete: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path: {
                    /** @description Nonzero unicast Ethernet MAC. */
                    mac: components["parameters"]["MAC"];
                    name: components["parameters"]["Name"];
                };
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Updated group */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientGroup"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Read the direct LAN caller's device state (TCP only) */
        get: operations["getDevice"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/context": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Get verified LAN connection and inheritable context */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Verified connection context; device is omitted for IP-only ingress without an Ethernet MAC */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["DeviceContext"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/diagnostics/explain": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Explain a new flow for the verified LAN connection
         * @description Read-only; administrator access is required, including for current-device diagnostics. Requires an HTTPS administrator key or browser session on a direct verified LAN connection; anonymous LAN access never grants administration. Unix and reverse proxies cannot provide current-device identity. Also requires X-Dae-API: 1 and verified LAN ingress. Ethernet ingress requires a direct matching neighbor; IP ingress requires no MAC. Identity overrides are rejected. Request limit 64 KiB, evaluation budget five seconds. No DNS queries, connections or scripts are executed.
         */
        post: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path?: never;
                cookie?: never;
            };
            requestBody: {
                content: {
                    "application/json": components["schemas"]["ExplainRequest"];
                };
            };
            responses: {
                /** @description Explanation and optional same-snapshot comparison */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ExplainResponse"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/mitm": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Set this device's HTTPS module override (TCP only) */
        put: operations["setMITM"];
        post?: never;
        /** Restore this device's HTTPS configuration (TCP only) */
        delete: operations["resetMITM"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/mitm-tests": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Create a current-browser transparent MITM challenge (direct LAN only)
         * @description Unix uses local socket permissions. TCP requires user or administrator credentials over HTTPS, or explicitly enabled anonymous verified LAN access. Current-device requests additionally require verified LAN identity.
         */
        post: operations["startMITMTest"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/mitm-tests/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Read this device's challenge observations */
        get: operations["getMITMTest"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/sets/{name}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /** Join a client set (TCP only) */
        put: operations["joinSet"];
        post?: never;
        /** Leave a client set (TCP only) */
        delete: operations["leaveSet"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/sets/{name}/impact": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                name: components["parameters"]["Name"];
            };
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Preview a current-device membership change
         * @description Administrator access, verified Ethernet LAN identity and X-Dae-API: 1 required. Requires an HTTPS administrator key or browser session on a direct verified LAN connection; anonymous LAN access never grants administration. Unix and reverse proxies cannot provide current-device identity. Does not change membership. Supply flow for before/after routing analysis.
         */
        post: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path: {
                    name: components["parameters"]["Name"];
                };
                cookie?: never;
            };
            requestBody: {
                content: {
                    "application/json": components["schemas"]["ClientImpactRequest"];
                };
            };
            responses: {
                /** @description Membership impact */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ClientImpact"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Read the direct LAN caller's identity and upstream runtime statistics */
        get: operations["getDeviceStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/device/traffic/series": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Read the direct LAN caller's multi-window traffic rate series
         * @description Strictly scoped to the requesting LAN device's verified MAC address. Supports rolling 1m, 15m, 1h, and 24h windows with zero cross-device or flow PII.
         */
        post: operations["getDeviceTrafficSeries"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/devices": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * List known LAN devices
         * @description Management authorization required. Aggregates configured client-set members, saved MITM overrides, kernel LAN neighbors, and live Observe devices when attached.
         */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path?: never;
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Known LAN devices */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["KnownDevices"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/devices/{mac}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Nonzero unicast Ethernet MAC. */
                mac: components["parameters"]["MAC"];
            };
            cookie?: never;
        };
        /**
         * Get saved device settings by MAC
         * @description Management authorization required. A null MITM override means configuration defaults, whose effective value may depend on source IP.
         */
        get: {
            parameters: {
                query?: never;
                header?: never;
                path: {
                    /** @description Nonzero unicast Ethernet MAC. */
                    mac: components["parameters"]["MAC"];
                };
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Saved device settings */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ManagedDevice"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/devices/{mac}/mitm": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Nonzero unicast Ethernet MAC. */
                mac: components["parameters"]["MAC"];
            };
            cookie?: never;
        };
        get?: never;
        /**
         * Set a device MITM override
         * @description Management authorization, X-Dae-API: 1 and X-Dae-MITM containing the current CA fingerprint required.
         */
        put: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                    /** @description Current CA SHA-256 fingerprint. */
                    "X-Dae-MITM": string;
                };
                path: {
                    /** @description Nonzero unicast Ethernet MAC. */
                    mac: components["parameters"]["MAC"];
                };
                cookie?: never;
            };
            requestBody: {
                content: {
                    "application/json": components["schemas"]["SetMITMRequest"];
                };
            };
            responses: {
                /** @description Updated device */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ManagedDevice"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        post?: never;
        /**
         * Restore a device's configured MITM default
         * @description Management authorization, X-Dae-API: 1, X-Dae-MITM containing the current CA fingerprint and an empty body required.
         */
        delete: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                    /** @description Current CA SHA-256 fingerprint. */
                    "X-Dae-MITM": string;
                };
                path: {
                    /** @description Nonzero unicast Ethernet MAC. */
                    mac: components["parameters"]["MAC"];
                };
                cookie?: never;
            };
            requestBody?: never;
            responses: {
                /** @description Updated device */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ManagedDevice"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/diagnostics/explain": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Explain using administrator-supplied context
         * @description Management authorization and X-Dae-API: 1 required. Read-only, 64 KiB request limit. Missing context produces incomplete results, never fabricated zero-valued identity.
         */
        post: {
            parameters: {
                query?: never;
                header: {
                    "X-Dae-API": "1";
                };
                path?: never;
                cookie?: never;
            };
            requestBody: {
                content: {
                    "application/json": components["schemas"]["ExplainRequest"];
                };
            };
            responses: {
                /** @description Explanation */
                200: {
                    headers: {
                        [name: string]: unknown;
                    };
                    content: {
                        "application/json": components["schemas"]["ExplainResponse"];
                    };
                };
                default: components["responses"]["Error"];
            };
        };
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/capabilities": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read active observability capabilities and runtime telemetry toggles
         * @description Administrator access required. Reports GeoIP metadata, kernel telemetry support, permission and current activation, configured flow history capacity, Inspect state and TLS keylog state. Reading capabilities does not start collection.
         */
        get: operations["getObserveCapabilities"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/dns/query": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Query recently observed DNS queries and answers
         * @description Administrator access and X-Dae-API: 1 required. Queries the bounded in-memory DNS query ring buffer with structured filters and cursor pagination (zero URL query parameters).
         */
        post: operations["queryObserveDNS"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/flows": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        /**
         * Clear completed flow history and observed DNS records
         * @description Administrator access, X-Dae-API: 1, and an empty request body required. Clears completed flows in the history ring and retained DNS records without disturbing active connections.
         */
        delete: operations["clearObserveFlows"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/flows/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed flow identifier. */
                id: components["parameters"]["FlowID"];
            };
            cookie?: never;
        };
        /**
         * Read a single flow with rule attribution, GeoIP metadata, and linked L7 summaries
         * @description Administrator access required. Returns 404 if the flow ID has been evicted or does not exist.
         */
        get: operations["getObserveFlow"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/flows/{id}/explain": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed flow identifier. */
                id: components["parameters"]["FlowID"];
            };
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Replay an observed flow against the current routing policy alongside its original matched rule
         * @description Administrator access and X-Dae-API: 1 required. Replays the flow's captured tuple, identity, SNI/HTTP, and DNS evidence into the current Explain engine, returning the historical rule, drift status, full ExplainResponse, and any recorded L7 plugin steps.
         */
        post: operations["explainObserveFlow"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/flows/export": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Export filtered flows as JSONL or CSV
         * @description Administrator access and X-Dae-API: 1 required. Exports matching active and retained completed flows in NDJSON (default) or CSV format.
         */
        post: operations["exportObserveFlows"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/flows/query": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Query active and recently completed flows
         * @description Administrator access and X-Dae-API: 1 required. Filters active flows and the bounded completed-flow ring buffer using structured fields and/or an optional routing-style predicate expression.
         */
        post: operations["queryObserveFlows"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/inspect": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read current MITM L7 inspection scope and buffer budget status
         * @description Administrator access required.
         */
        get: operations["getObserveInspect"];
        /**
         * Dynamically update MITM L7 inspection scope and body capture settings
         * @description Administrator access and X-Dae-API: 1 required. Updates the supplied fields atomically without reloading the control plane. An enabled scope needs an allow rule.
         */
        put: operations["updateObserveInspect"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/keylog": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read TLS keylog capture state, enabled legs, and ring buffer usage
         * @description Administrator access required. Never exposes secret key material.
         */
        get: operations["getObserveKeylog"];
        /**
         * Enable, disable, or update captured TLS legs for the keylog manager
         * @description Administrator access and X-Dae-API: 1 required. Takes effect immediately on subsequent TLS handshakes without rebuilding proxy dialers.
         */
        put: operations["updateObserveKeylog"];
        post?: never;
        /**
         * Zero and clear all buffered TLS secrets in the in-memory keylog ring
         * @description Administrator access, X-Dae-API: 1, and an empty request body required.
         */
        delete: operations["clearObserveKeylog"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/keylog/export": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Export buffered TLS handshakes in NSS Key Log format
         * @description Administrator access and X-Dae-API: 1 required. Accepts optional JSON filters (flow_id, conn_id, client_random, legs, since) with zero URL query parameters. Responds with Cache-Control: no-store and Content-Disposition: attachment; filename="dae-sslkeylog.txt".
         */
        post: operations["exportObserveKeylog"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/keylog/stream": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Stream live NSS TLS keylog lines for real-time Wireshark decryption
         * @description Administrator access and X-Dae-API: 1 required. Streams buffered and live NSS TLS keylog lines over Server-Sent Events (default, with epoch-scoped Last-Event-ID '<epoch>:<seq>' resume) or raw text/plain NSS lines when Accept: text/plain is sent. Read-only by default; when auto_enable is true, acquires a daemon-managed capture lease that keeps requested legs enabled while active and restores base configuration cleanly on disconnect without clobbering concurrent admin edits. Survives configuration reloads.
         */
        post: operations["streamObserveKeylog"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/l7": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        /**
         * Clear captured L7 HTTP, WebSocket, and gRPC exchanges
         * @description Administrator access, X-Dae-API: 1, and an empty request body required. Releases all retained L7 exchanges and body buffers.
         */
        delete: operations["clearObserveL7"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/l7/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed L7 exchange identifier. */
                id: components["parameters"]["ExchangeID"];
            };
            cookie?: never;
        };
        /**
         * Read detailed headers, timings, plugin mutations, and WS/gRPC metadata for an L7 exchange
         * @description Administrator access required.
         */
        get: operations["getObserveL7Exchange"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/l7/{id}/body": {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed L7 exchange identifier. */
                id: components["parameters"]["ExchangeID"];
            };
            cookie?: never;
        };
        /**
         * Read lazily decoded request and response bodies captured for an L7 exchange
         * @description Administrator access required. Decompresses captured wire bytes on demand with bounded output limits.
         */
        get: operations["getObserveL7Body"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/l7/export": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Export captured L7 exchanges as HAR 1.2 or JSONL
         * @description Administrator access and X-Dae-API: 1 required. Exports matching captured L7 exchanges as HAR 1.2 (default) or NDJSON, optionally including lazily decompressed bodies while preserving header redaction.
         */
        post: operations["exportObserveL7"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/l7/query": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Query captured L7 HTTP, WebSocket, and gRPC exchanges
         * @description Administrator access and X-Dae-API: 1 required. Queries the bounded in-memory L7 exchange ring.
         */
        post: operations["queryObserveL7"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/settings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /**
         * Update runtime observability toggles such as kernel flow telemetry
         * @description Administrator access and X-Dae-API: 1 required. Changes permission for eBPF flow telemetry without reloading the control plane. With zero history, kernel telemetry runs only while an eligible flow, topology or stats subscriber is connected.
         */
        put: operations["updateObserveSettings"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/stats": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Read multi-window traffic time-series, GeoIP breakdown, node locations, and top-K tables
         * @description Administrator access and X-Dae-API: 1 required. Supports 1m, 15m, 1h, 24h, and all windows with optional FlowFilter scoping.
         */
        post: operations["getObserveStats"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/stream": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Stream live flows, topology, stats, DNS and L7 metadata over Server-Sent Events
         * @description Administrator access and X-Dae-API: 1 required. Accepts a JSON filter and channel subscription body (zero URL query parameters) and responds with text/event-stream frames whose data payload is an ObserveStreamEvent JSON object. Survives configuration reloads. Reconnecting starts a new live subscription. With zero history, flows, stats and topology subscribers share collection until the last disconnects. DNS and L7 metadata subscriptions are independent. Ordinary frames carry summaries. Captured bodies and TLS secrets use separate administrator endpoints. Retained records can be queried when explicit retention or scoped Inspect provides them.
         */
        post: operations["streamObserve"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/moon/topology": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Read the live traffic topology graph snapshot
         * @description Administrator access and X-Dae-API: 1 required. Returns a topology DAG (source -> policy -> [mitm] -> outbound -> destination) computed from active and recent flows.
         */
        post: operations["getObserveTopology"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/operations": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Queue a daemon configuration operation
         * @description Requires administration. Returns a unique operation ID immediately; poll GET /api/operations/{id} for the result. Reload reads configuration from disk; suspend disables interception; refresh uses the accepted configuration. Operations execute serially. The queue holds at most 16 pending operations; a full queue or a duplicate pending refresh returns 409. Local Unix operation routes remain available throughout plane replacement.
         */
        post: operations["submitOperation"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/operations/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read one daemon operation
         * @description Requires administration and an empty body. IDs are unique across restarts. The daemon retains the 64 most recently finished operations plus active and queued work; unknown or expired IDs return 404. A client timeout does not cancel accepted work.
         */
        get: operations["operation"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/plugins/{instance}/actions/{action}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Invoke a plugin-defined administrative action
         * @description Requires administration. Dispatches a plugin-defined action path (such as scripts/run or store/migrate) to the named live plugin instance. Request and response JSON schemas, status codes (for example 200 or 202), and action semantics are defined by each plugin's OpenAPI fragment. Unknown instance, unsupported action handler, or unknown action: 404; invalid JSON or arguments: 400; state conflict or busy resource: 409; inactive or unavailable runtime, or canceled/timed-out request: 503; internal error or published-but-unconfirmed persistence: 500.
         */
        post: operations["invokePluginAction"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/probes": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Request configured outbound connectivity probes
         * @description Requires administration. Uses the outbound's configured DNS probe, existing concurrency bounds and timeouts. No arbitrary URL, network, or timeout overrides are accepted. node_id selects one path; omission or an empty value selects all paths. Returns 202 immediately with accepted IDs; repeated requests for queued/running work coalesce. Selector results are available through GET /api/selectors (checking/tested/checked_at/healthy/latency_ms); other outbounds publish their runtime health and latency through GET /api/status. This is not a persistent probe job and does not change selection or monitoring configuration. Unknown outbound: 404; invalid node/body: 400; unchecked builtin: 409.
         */
        post: operations["probe"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/resources": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read the latest resource refresh and next automatic check
         * @description Requires administration. Reports the latest API or automatic refresh. History is reset on daemon restart. Empty request body.
         */
        get: operations["resourceRefreshStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/resources/refresh": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Refresh subscriptions, modules and dependencies
         * @description Requires administration and an empty request body. Uses the accepted configuration and attempts all downloads regardless of update intervals; does not read configuration edits from disk. Returns 202 immediately; poll GET /api/operations/{id} for this request’s completion. Concurrent queued/running refreshes return 409. Refreshes and reloads publish serially. Invalid candidates leave the current runtime active; available validated snapshots can be used on download failure.
         */
        post: operations["refreshResources"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/selectors": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * List manual selectors (requires administration)
         * @description Unix uses local socket permissions. TCP requires user or administrator credentials over HTTPS, or explicitly enabled anonymous verified LAN access.
         */
        get: operations["getSelectors"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/selectors/{group}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        /**
         * Override a selector
         * @description Unix uses local socket permissions. TCP requires administrator credentials over HTTPS. LAN access alone never grants administration.
         */
        put: operations["selectNode"];
        post?: never;
        /**
         * Restore an explicitly configured selector(n) default; 409 when none exists
         * @description Unix uses local socket permissions. TCP requires administrator credentials over HTTPS. LAN access alone never grants administration.
         */
        delete: operations["resetSelector"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/session": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read the current management identity and available features
         * @description The caller may authenticate with a key, a browser session, verified LAN access when configured, or Unix socket permissions. Feature flags report which optional APIs this caller can use. The response contains no credentials.
         */
        get: operations["getSessionContext"];
        /**
         * Create a browser session
         * @description Exchange a raw user or administrator key over HTTPS for a seven-day HttpOnly Cookie session scoped to the API host and role. The response never exposes the credential to JavaScript. Existing sessions, anonymous LAN access and Unix socket identity cannot issue or renew a session. Key rotation invalidates sessions for that role.
         */
        put: operations["login"];
        post?: never;
        /**
         * Clear the browser session cookie
         * @description Clears the host-only cookie even when expired. Origin and mutation-header checks still apply. Other copies remain valid until expiry or key rotation; logout is not server-side revocation.
         */
        delete: operations["logout"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/status": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Read the runtime snapshot
         * @description Unix uses local socket permissions. TCP requires user or administrator credentials over HTTPS, or explicitly enabled anonymous verified LAN access. User and anonymous LAN responses omit plugins[].details; full plugin reports and script notifications require administration.
         */
        get: operations["getStatus"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/api/traffic/series": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        /**
         * Read the process-wide multi-window traffic rate series
         * @description Unix uses local socket permissions. TCP requires user or administrator credentials over HTTPS, or explicitly enabled anonymous verified LAN access. Supports rolling 1m, 15m, 1h, and 24h windows.
         */
        post: operations["getTrafficSeries"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof index
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofIndex"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/allocs": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof allocs
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofAllocs"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/block": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof block
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofBlock"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/cmdline": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof cmdline
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofCmdline"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/goroutine": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof goroutine
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofGoroutine"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/heap": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof heap
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofHeap"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/mutex": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof mutex
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofMutex"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/profile": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof profile
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofProfile"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/symbol": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof symbol
         * @description Enabled by api.pprof. Accepts plus-separated program counters in the raw query.
         */
        get: operations["pprofSymbol"];
        put?: never;
        /**
         * Resolve Go program counters
         * @description Enabled by api.pprof. Browser sessions require X-Dae-API: 1.
         */
        post: operations["pprofSymbolLookup"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/threadcreate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof threadcreate
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofThreadcreate"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/debug/pprof/trace": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /**
         * Standard Go pprof trace
         * @description Enabled by api.pprof. Unix requires no key. HTTPS requires the administrator Bearer credential or Basic username dae and administrator key as password. Standard pprof query parameters are accepted.
         */
        get: operations["pprofTrace"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/metrics": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        /** Prometheus metrics */
        get: operations["metrics"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        Availability: {
            alive: boolean;
            /** Format: date-time */
            alive_since: string;
            /** Format: int64 */
            checks_failed: number;
            /** Format: int64 */
            checks_since_alive: number;
            /** Format: int64 */
            checks_total: number;
            /** Format: date-time */
            last_check_at: string;
            /** Format: date-time */
            last_connection_failure_at: string;
            /**
             * Format: int64
             * @description Duration in nanoseconds.
             */
            last_failure_duration: number;
            /** Format: date-time */
            last_failure_started_at: string;
            recent_24h: components["schemas"]["AvailabilityWindow"];
            seen: boolean;
            /** Format: double */
            up_ratio: number;
        };
        AvailabilityWindow: {
            /** Format: int64 */
            checks_failed: number;
            /** Format: int64 */
            checks_total: number;
            /** Format: double */
            up_ratio: number;
        };
        /** @description Process-wide MITM body buffer budget. Byte counters measure reserved buffer storage; denied counts rejected reservations. */
        BufferMemoryStatus: {
            /** @description Rejected reservation count over the process lifetime (unsigned 64-bit integer). */
            denied: number;
            /**
             * Format: int64
             * @description Configured byte limit. Lowering it does not revoke existing reservations, so used may temporarily exceed limit.
             */
            limit: number;
            /**
             * Format: int64
             * @description Peak reserved bytes over the process lifetime.
             */
            peak: number;
            /**
             * Format: int64
             * @description Currently reserved bytes.
             */
            used: number;
        };
        Certificate: {
            fingerprint: string;
            /** @description Current MITM verification generation; present only when interception tests are available. Discard only MITM results when it changes. HTTPS acceptance depends on the CA fingerprint. */
            mitm_test_generation?: string;
            /** @description Exact virtual HTTPS origins allowed for MITM challenges. CA trust is checked independently with a fresh-leaf challenge on the current API socket. */
            mitm_test_origins?: string[];
            name: string;
        };
        /** @description A one-minute CA trust challenge bound to the source IP, router IP and initiating page origin. A POST response is not proof; GET requires a TLS handshake using a leaf issued after challenge creation. */
        CertificateTest: {
            ca_fingerprint: string;
            /** Format: date-time */
            expires_at: string;
            id: string;
        };
        ClientGroup: {
            description: string;
            ipset?: string;
            members: string[];
            name: string;
            nftset?: string;
        };
        ClientGroups: {
            groups: components["schemas"]["ClientGroup"][];
        };
        /** @description References to the client group in active rules, not a flow evaluation. Rules have status referenced; policy_match reports applicability from the ingress context, without evaluating destination conditions or rule order. Policy flow and outbound rules retain each policy occurrence, while global system or plugin references appear once without a policy. Conditions report membership predicate values before and after the proposal. Supply flow for a separate before/after trace. */
        ClientImpact: {
            connection_behavior: string;
            exports: string[];
            generation: number;
            joined_after: boolean;
            joined_before: boolean;
            name: string;
            rules: components["schemas"]["ExplainStep"][];
            trace?: components["schemas"]["ExplainResponse"];
        };
        ClientImpactRequest: {
            context: components["schemas"]["DiagnosticContext"];
            flow?: components["schemas"]["DiagnosticFlow"];
            joined: boolean;
            /** @description When true and flow.destination.ip is omitted for a hostname, auto-fill a destination IP from cached domain records or DNS lookup without modifying live routing state. */
            resolve?: boolean;
        };
        ClientSetState: {
            description: string;
            joined: boolean;
            name: string;
        };
        DeviceContext: {
            context: components["schemas"]["DiagnosticContext"];
            device?: components["schemas"]["DeviceState"];
            fields: components["schemas"]["DiagnosticField"][];
            generation: number;
        };
        DeviceOutboundStatus: {
            name: string;
            stats: components["schemas"]["PathStats"];
        };
        DeviceState: {
            mac: string;
            mitm?: components["schemas"]["MITMState"] | null;
            sets: components["schemas"]["ClientSetState"][];
            source_ip: string;
        };
        /** @description The requesting device's MAC-attributed upstream paths. IPv4 and IPv6 share the MAC identity. Counters survive reload and reset on daemon restart. Kernel passthrough, local HTTP/DNS responses and daemon-originated work are excluded; splice deltas are included. */
        DeviceStatus: {
            device: components["schemas"]["DeviceState"];
            /** Format: int64 */
            direct_fallback_connections: number;
            networks: components["schemas"]["PathStats"][];
            outbounds: components["schemas"]["DeviceOutboundStatus"][];
            /** @enum {string} */
            scope: "userspace_upstream";
            /** Format: date-time */
            started_at: string;
            stats: components["schemas"]["PathStats"];
        };
        DiagnosticAssumptions: {
            bindings?: components["schemas"]["DiagnosticBinding"][];
            client_sets?: {
                [key: string]: boolean;
            };
            mitm?: boolean;
            outbounds?: {
                [key: string]: boolean;
            };
        };
        DiagnosticBinding: {
            domains: string[];
            ip: string;
        };
        DiagnosticContext: {
            dscp?: number;
            ifindex?: number;
            interface?: string;
            /**
             * @description IP ingress has no Ethernet identity; an omitted link type means unknown.
             * @enum {string}
             */
            link_type?: "ethernet" | "ip";
            mac?: string;
            mark?: number;
            /** @enum {string} */
            origin?: "lan" | "local" | "daemon";
            physical_ifindex?: number;
            policy?: string;
            process_name?: string;
            source_ip?: string;
            source_port?: number;
        };
        DiagnosticDNS: {
            answer_ips?: string[];
            cd?: boolean;
            class?: string;
            do?: boolean;
            name: string;
            rcode?: number;
            rd?: boolean;
            type?: string;
            udp_size?: number;
            upstream?: string;
        };
        DiagnosticField: {
            name: string;
            source: string;
            value: string;
        };
        DiagnosticFlow: {
            destination: components["schemas"]["DiagnosticTarget"];
            http?: components["schemas"]["DiagnosticHTTP"];
            /** @enum {string} */
            protocol?: "tcp" | "udp";
            sni?: string;
        };
        DiagnosticHTTP: {
            headers?: {
                [key: string]: string[];
            };
            host?: string;
            method?: string;
            response_headers?: {
                [key: string]: string[];
            };
            response_status?: number;
            url: string;
        };
        DiagnosticSource: {
            column?: number;
            expression: string;
            file?: string;
            line?: number;
        };
        DiagnosticTarget: {
            domain?: string;
            ip?: string;
            port?: number;
        };
        DNSAnswerRecord: {
            ttl: number;
            type: string;
            value: string;
        };
        DNSFilter: {
            ip?: string;
            mac?: string;
            outbound?: string;
            /** @enum {string} */
            protocol?: "udp" | "tcp" | "doh" | "dot" | "doq" | "plugin";
            qname?: string;
            qtype?: string;
            rcode?: string;
            search?: string;
            /** Format: date-time */
            since?: string;
            /** Format: date-time */
            until?: string;
            upstream?: string;
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        DNSQueryRecord: {
            answer_ips?: string[];
            answers?: components["schemas"]["DNSAnswerRecord"][];
            /** @description Observation omitted answers that exceeded its per-query count or size limit. */
            answers_truncated?: boolean;
            cache_hit?: boolean;
            client_ip?: string;
            client_mac?: string;
            cnames?: string[];
            /** @description Up to 64 validated destination IPs in answer order and their effective TTLs in seconds from response completion, including CNAME limits. An absent address provides no client-side correlation evidence. */
            correlation_ttls?: {
                [key: string]: number;
            };
            /** Format: double */
            duration_ms: number;
            error?: string;
            hostname?: string;
            id: string;
            outbound?: string;
            /** @enum {string} */
            protocol: "udp" | "tcp" | "doh" | "dot" | "doq" | "plugin";
            qname: string;
            qtype: string;
            rcode: string;
            rule_summary?: string;
            /** Format: date-time */
            timestamp: string;
            upstream?: string;
        };
        DNSQueryRequest: {
            cursor?: string;
            filter?: components["schemas"]["DNSFilter"];
            limit?: number;
        };
        DNSQueryResponse: {
            next_cursor?: string;
            /** Format: date-time */
            observed_at: string;
            queries: components["schemas"]["DNSQueryRecord"][];
            /** @constant */
            schema: 1;
            total: number;
        };
        DomainEvidence: {
            domain: string;
            ip: string;
            resident: boolean;
            /** Format: date-time */
            retain_until?: string;
            source: string;
        };
        DomainEvidenceRecord: {
            domain: string;
            ip: string;
            /** Format: date-time */
            last_seen: string;
            sources?: string[];
            stale: boolean;
            /** Format: int64 */
            ttl_seconds: number;
        };
        ExplainCondition: {
            actual: string;
            expected: string;
            expression: string;
            match: string;
            reason: string;
            status: string;
        };
        ExplainDecision: {
            capture?: string[];
            complete: boolean;
            mark: number;
            missing?: string[];
            must: boolean;
            original_outbound?: string;
            original_target?: string;
            outbound?: string;
            policy?: string;
            rule_id?: string;
            targets?: string[];
            verdict: string;
        };
        ExplainNode: {
            id: string;
            name: string;
            reason: string;
            selected: boolean;
            selection?: components["schemas"]["SelectionStatus"];
            usable: boolean;
        };
        ExplainOutbound: {
            available: boolean;
            name: string;
            network: string;
            nodes: components["schemas"]["ExplainNode"][];
            /** Format: date-time */
            observed_at: string;
            policy: string;
            random: boolean;
        };
        ExplainRequest: {
            compare?: components["schemas"]["DiagnosticAssumptions"];
            context: components["schemas"]["DiagnosticContext"];
            /** @enum {string} */
            detail?: "rules" | "predicates";
            dns?: components["schemas"]["DiagnosticDNS"];
            flow: components["schemas"]["DiagnosticFlow"];
            /**
             * @description domain reads retained records without DNS queries; destination domain and IP filters are intersected when both are supplied.
             * @enum {string}
             */
            kind?: "flow" | "dns" | "domain" | "outbound" | "plugins";
            network?: string;
            outbound?: string;
            /** @description When true and destination.ip is omitted for a flow with a hostname, auto-fill a destination IP from cached domain records or DNS lookup without modifying live routing state. */
            resolve?: boolean;
        };
        ExplainResponse: {
            compared?: components["schemas"]["ExplainResult"];
            context: components["schemas"]["DiagnosticField"][];
            current: components["schemas"]["ExplainResult"];
            generation: number;
            /** Format: date-time */
            observed_at: string;
            /** @constant */
            schema: 1;
        };
        ExplainResult: {
            assumptions?: components["schemas"]["DiagnosticAssumptions"];
            decision: components["schemas"]["ExplainDecision"];
            domains: components["schemas"]["DomainEvidence"][];
            notes: string[];
            outbounds: components["schemas"]["ExplainOutbound"][];
            steps: components["schemas"]["ExplainStep"][];
        };
        ExplainStep: {
            action?: string;
            conditions?: components["schemas"]["ExplainCondition"][];
            expression: string;
            id: string;
            mark?: number;
            match: string;
            /**
             * @description Identifies dae-injected internal or plugin rules; absent for user-configured rules.
             * @enum {string}
             */
            origin?: "internal" | "plugin";
            outbound?: string;
            parent?: string;
            /** @description Routing policy for this occurrence; absent for a global system or plugin membership reference. */
            policy?: string;
            /**
             * @description Whether this policy is selected for the request context. Independent of the rule match; unknown when ingress is missing and multiple policies are active. Absent when there is no policy.
             * @enum {string}
             */
            policy_match?: "match" | "miss" | "unknown";
            reason: string;
            /** @description Source configuration section, such as rules or routing. */
            section?: string;
            sources?: components["schemas"]["DiagnosticSource"][];
            stage: string;
            status: string;
            targets?: string[];
        };
        /** @description Classified failure metadata; message is display text and must not be used as a metric label. */
        FailureSnapshot: {
            code?: string;
            /** Format: int64 */
            episode_id: number;
            layer: string;
            message: string;
            /** Format: date-time */
            occurred_at: string;
            origin: string;
            phase: string;
            reason: string;
            resource: components["schemas"]["ResourceRef"];
            scope: string;
        };
        FlowClearResponse: {
            cleared_dns: number;
            cleared_flows: number;
            /** @constant */
            schema: 1;
        };
        FlowDetailResponse: {
            dns_queries?: components["schemas"]["DNSQueryRecord"][];
            domain_evidence?: components["schemas"]["DomainEvidenceRecord"][];
            flow: components["schemas"]["FlowRecord"];
            generation: number;
            keylog?: components["schemas"]["FlowKeylogSummary"];
            l7_exchanges?: components["schemas"]["L7Exchange"][];
            network?: components["schemas"]["FlowNetworkContext"];
            /** Format: date-time */
            observed_at: string;
            related_flows?: components["schemas"]["FlowRecord"][];
            /** @constant */
            schema: 1;
        };
        FlowExplainRequest: {
            compare?: components["schemas"]["DiagnosticAssumptions"];
            /** @enum {string} */
            detail?: "rules" | "predicates";
        };
        FlowExplainResponse: {
            current_generation: number;
            drifted: boolean;
            explain?: components["schemas"]["ExplainResponse"];
            flow: components["schemas"]["FlowRecord"];
            flow_id: string;
            l7_plugin_steps?: components["schemas"]["L7PluginStep"][];
            original_generation: number;
            original_rule?: components["schemas"]["FlowRuleAttribution"];
            /** @constant */
            schema: 1;
        };
        FlowExportRequest: {
            filter?: components["schemas"]["FlowFilter"];
            /** @enum {string} */
            format?: "jsonl" | "csv";
            limit?: number;
            /** @enum {string} */
            order?: "desc" | "asc";
            /** @enum {string} */
            sort_by?: "updated_at" | "started_at" | "bytes" | "upload_bytes" | "download_bytes" | "duration_ms";
        };
        FlowFilter: {
            active_only?: boolean;
            asns?: number[];
            bridge_ports?: string[];
            close_reasons?: string[];
            countries?: string[];
            datapaths?: ("kernel" | "userspace" | "mitm")[];
            dest_ips?: string[];
            dest_ports?: number[];
            /** @description Matches the source MAC or IP of outbound flows, or the LAN destination MAC or IP of forwarded inbound flows. */
            device_ids?: string[];
            directions?: ("outbound" | "inbound")[];
            domains?: string[];
            effective_outbounds?: string[];
            egress_interfaces?: string[];
            exclude?: components["schemas"]["FlowFilterExclude"];
            /** @description Exclude a flow when it matches all dimensions of any path. */
            exclude_paths?: components["schemas"]["FlowFilterExclude"][];
            expr?: string;
            /** @description Additional predicate expressions combined with expr using AND. L7 predicates are evaluated against the same exchange. */
            expressions?: string[];
            has_domain?: boolean;
            has_error?: boolean;
            has_keylog?: boolean;
            /** @description Whether the flow has a source MAC address. */
            has_mac?: boolean;
            ingress_interfaces?: string[];
            l7_protocols?: ("http" | "h2" | "h3" | "ws" | "grpc")[];
            macs?: string[];
            min_bytes?: number;
            /** Format: int64 */
            min_duration_ms?: number;
            mitm_only?: boolean;
            nodes?: string[];
            outbounds?: string[];
            ports?: number[];
            processes?: string[];
            protocols?: ("tcp" | "udp")[];
            rule?: components["schemas"]["FlowRuleSelector"];
            search?: string;
            /** @description Additional search terms, each of which must match the flow. */
            search_terms?: string[];
            /** Format: date-time */
            since?: string;
            source_ips?: string[];
            /** Format: date-time */
            until?: string;
            verdicts?: ("direct" | "proxy" | "block" | "mitm")[];
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        FlowFilterExclude: {
            asns?: number[];
            bridge_ports?: string[];
            close_reasons?: string[];
            countries?: string[];
            datapaths?: ("kernel" | "userspace" | "mitm")[];
            dest_ips?: string[];
            dest_ports?: number[];
            /** @description Matches the source MAC or IP of outbound flows, or the LAN destination MAC or IP of forwarded inbound flows. */
            device_ids?: string[];
            directions?: ("outbound" | "inbound")[];
            domains?: string[];
            effective_outbounds?: string[];
            egress_interfaces?: string[];
            has_domain?: boolean;
            has_error?: boolean;
            has_keylog?: boolean;
            /** @description Whether the flow has a source MAC address. */
            has_mac?: boolean;
            ingress_interfaces?: string[];
            l7_protocols?: ("http" | "h2" | "h3" | "ws" | "grpc")[];
            macs?: string[];
            mitm_only?: boolean;
            nodes?: string[];
            outbounds?: string[];
            ports?: number[];
            processes?: string[];
            protocols?: ("tcp" | "udp")[];
            rule?: components["schemas"]["FlowRuleSelector"];
            search?: string;
            /** @description Additional search terms. Any matching term excludes a flow in exclude. In exclude_paths all terms in the same path must match. */
            search_terms?: string[];
            source_ips?: string[];
            verdicts?: ("direct" | "proxy" | "block" | "mitm")[];
        };
        FlowKeylogSummary: {
            available: boolean;
            client_randoms?: string[];
            handshake_count: number;
            legs?: ("mitm_downstream" | "mitm_upstream" | "proxy_outbound" | "dns_upstream")[];
        };
        FlowNetworkContext: {
            bridge_port?: string;
            bridge_port_ifindex?: number;
            bridge_vlan?: number;
            dial_target?: string;
            /** @enum {string} */
            direction?: "outbound" | "inbound";
            dscp?: number;
            egress_ifindex?: number;
            egress_interface?: string;
            failover?: boolean;
            ifindex?: number;
            in_interface?: string;
            /** @enum {integer} */
            ip_version?: 4 | 6;
            mark?: number;
            nat_dest_ip?: string;
            nat_dest_port?: number;
            /** @enum {string} */
            origin?: "lan" | "local" | "daemon" | "wan";
            original_outbound?: string;
            phys_in_interface?: string;
            physinif?: number;
        };
        FlowQueryRequest: {
            cursor?: string;
            filter?: components["schemas"]["FlowFilter"];
            limit?: number;
            /** @enum {string} */
            order?: "desc" | "asc";
            /** @enum {string} */
            sort_by?: "updated_at" | "started_at" | "bytes" | "upload_bytes" | "download_bytes" | "duration_ms";
        };
        FlowQueryResponse: {
            active: number;
            flows: components["schemas"]["FlowRecord"][];
            generation: number;
            next_cursor?: string;
            /** Format: date-time */
            observed_at: string;
            /** @constant */
            schema: 1;
            total: number;
        };
        FlowRecord: {
            alpn?: string;
            bridge_port?: string;
            bridge_port_ifindex?: number;
            bridge_vlan?: number;
            client_sets?: string[];
            /** @enum {string} */
            close_reason?: "fin" | "rst" | "udp_timeout" | "error" | "evicted" | "state_lost";
            /** Format: date-time */
            closed_at?: string;
            /** @description Process-wide sequence when this terminal flow was committed to the flow table. */
            completion_seq?: number;
            /** @enum {string} */
            datapath: "kernel" | "userspace" | "mitm";
            dest_geo?: components["schemas"]["GeoLocation"];
            dest_ip: string;
            dest_port: number;
            /** Format: double */
            dial_ms?: number;
            /** @enum {string} */
            direction?: "outbound" | "inbound";
            dns_count?: number;
            /** Format: double */
            dns_ms?: number;
            dns_rcode?: string;
            dns_upstream?: string;
            domain?: string;
            download_bytes: number;
            download_rate_bps?: number;
            dscp?: number;
            /** Format: int64 */
            duration_ms: number;
            egress_ifindex?: number;
            egress_interface?: string;
            error?: string;
            flow_id: string;
            has_keylog?: boolean;
            hostname?: string;
            id: string;
            ifindex?: number;
            ingress_ifindex?: number;
            ingress_interface?: string;
            interface?: string;
            /** @enum {integer} */
            ip_version: 4 | 6;
            l7_count?: number;
            /** @enum {string} */
            l7_protocol?: "http" | "h2" | "h3" | "ws" | "grpc";
            mac?: string;
            mark?: number;
            mitm?: boolean;
            nat_dest_ip?: string;
            nat_dest_port?: number;
            node_geo?: components["schemas"]["GeoLocation"];
            node_id?: string;
            node_name?: string;
            /** @enum {string} */
            origin?: "lan" | "local" | "daemon" | "wan";
            original_outbound?: string;
            outbound?: string;
            physical_ifindex?: number;
            pid?: number;
            process_name?: string;
            /** @enum {string} */
            protocol: "tcp" | "udp";
            reason?: string;
            rule?: components["schemas"]["FlowRuleAttribution"];
            sni?: string;
            source_ip: string;
            source_port: number;
            /** Format: date-time */
            started_at: string;
            /** @enum {string} */
            state: "active" | "closed" | "blocked";
            tls_cipher?: string;
            tls_version?: string;
            /** Format: double */
            ttfb_ms?: number;
            /** Format: date-time */
            updated_at: string;
            upload_bytes: number;
            upload_rate_bps?: number;
            /** @enum {string} */
            verdict: "direct" | "proxy" | "block" | "mitm";
        };
        FlowRuleAttribution: {
            expression?: string;
            generation: number;
            policy?: string;
            rule_id?: string;
            sources?: components["schemas"]["DiagnosticSource"][];
        };
        FlowRuleSelector: {
            expression?: string;
            generation: number;
            id?: string;
            policy: string;
        };
        GeoLocation: {
            as_org?: string;
            asn?: number;
            city?: string;
            continent_code?: string;
            country_code?: string;
            country_name?: string;
            /** Format: double */
            latitude?: number;
            /** Format: double */
            longitude?: number;
        };
        GroupAvailability: {
            alive: boolean;
            /** Format: date-time */
            alive_since: string;
            /** Format: int64 */
            checks_failed: number;
            /** Format: int64 */
            checks_since_alive: number;
            /** Format: int64 */
            checks_total: number;
            /** Format: date-time */
            last_check_at: string;
            /** Format: date-time */
            last_connection_failure_at: string;
            /**
             * Format: int64
             * @description Duration in nanoseconds.
             */
            last_failure_duration: number;
            /** Format: date-time */
            last_failure_started_at: string;
            recent: components["schemas"]["GroupStateWindow"];
            recent_24h: components["schemas"]["AvailabilityWindow"];
            seen: boolean;
            switches: components["schemas"]["SelectionSwitches"];
            /** Format: double */
            up_ratio: number;
        };
        /** @enum {string} */
        GroupHealth: "healthy" | "warning" | "degraded";
        GroupStateWindow: {
            /** @description For checked groups, 10 oldest-first buckets spanning the last hour (6 minutes each); the worst state in each bucket. Unchecked groups have no history. */
            states: ("unknown" | "available" | "unavailable")[];
        };
        GroupStatus: {
            availability: components["schemas"]["GroupAvailability"];
            check_async?: boolean;
            checks_connectivity: boolean;
            /** @enum {string} */
            connectivity?: "available" | "checking" | "unavailable";
            critical: boolean;
            health: components["schemas"]["GroupHealth"];
            name: string;
            /** @description Network order: tcp4, tcp6, udp4, udp6. */
            networks: components["schemas"]["PathStats"][];
            nodes: components["schemas"]["NodeStatus"][];
            policy: string;
            /** @description Network order: tcp4, tcp6, udp4, udp6. */
            selected_node_ids: string[];
            stats: components["schemas"]["PathStats"];
            /** @enum {string} */
            target_kind: "group" | "node" | "builtin";
        };
        InboundProbeSummary: {
            budget_dropped?: number;
            by_interface?: {
                [key: string]: number;
            };
            tcp_syn_no_local_listener?: number;
            udp_no_local_listener?: number;
        };
        InspectConfig: {
            capture_body: boolean;
            enabled: boolean;
            hosts?: string[];
            /** Format: int64 */
            max_body_bytes?: number;
            ports?: number[];
            redact_headers?: boolean;
        };
        InspectStatus: {
            active: boolean;
            /** Format: int64 */
            budget_limit: number;
            /** Format: int64 */
            budget_used: number;
            /** Format: int64 */
            captured_count: number;
            config: components["schemas"]["InspectConfig"];
            dropped_count: number;
            mitm_enabled: boolean;
            /** @description Destination IP candidates waiting for a slot in the kernel inspection table. */
            omitted_candidates?: number;
            /** @constant */
            schema: 1;
        };
        InspectUpdateRequest: {
            add_hosts?: string[];
            capture_body?: boolean;
            enabled?: boolean;
            hosts?: string[];
            /** Format: int64 */
            max_body_bytes?: number;
            ports?: number[];
            redact_headers?: boolean;
            remove_hosts?: string[];
        };
        KeylogExportRequest: {
            client_random?: string;
            conn_id?: string;
            flow_id?: string;
            legs?: ("mitm_downstream" | "mitm_upstream" | "proxy_outbound" | "dns_upstream")[];
            /** Format: date-time */
            since?: string;
        };
        KeylogStatus: {
            active_leases?: number;
            active_streams?: number;
            dropped_total: number;
            enabled: boolean;
            file_active?: boolean;
            file_configured: boolean;
            /** @description Keylog lines dropped from the file queue because it was full. The in-memory ring and live stream are unaffected. */
            file_dropped_total?: number;
            /** @description Keylog file write, rotation, or close failures. */
            file_errors_total?: number;
            file_path?: string;
            handshakes_total: number;
            last_error?: string;
            legs: ("mitm_downstream" | "mitm_upstream" | "proxy_outbound" | "dns_upstream")[];
            lines_total: number;
            /** Format: int64 */
            ring_bytes: number;
            ring_capacity: number;
            /** Format: int64 */
            ring_max_bytes: number;
            ring_used: number;
            /** @constant */
            schema: 1;
        };
        KeylogStreamRequest: {
            auto_enable?: boolean;
            backfill?: boolean;
            client_random?: string;
            conn_id?: string;
            flow_id?: string;
            hosts?: string[];
            legs?: ("mitm_downstream" | "mitm_upstream" | "proxy_outbound" | "dns_upstream")[];
            purge_on_exit?: boolean;
            /** Format: date-time */
            since?: string;
        };
        KeylogUpdateRequest: {
            enabled?: boolean;
            legs?: ("mitm_downstream" | "mitm_upstream" | "proxy_outbound" | "dns_upstream")[];
            purge?: boolean;
        };
        KnownDevice: {
            active: boolean;
            active_flows: number;
            client_sets: string[];
            download_rate_bps: number;
            hostname?: string;
            ips: string[];
            /** Format: date-time */
            last_seen?: string;
            mac: string;
            mitm_override: boolean | null;
            upload_rate_bps: number;
        };
        KnownDevices: {
            devices: components["schemas"]["KnownDevice"][];
        };
        L7BodyPayload: {
            /** Format: int64 */
            captured_bytes: number;
            content_encoding?: string;
            content_type?: string;
            data: string;
            decoded?: boolean;
            /** @enum {string} */
            encoding: "utf8" | "base64";
            omitted_reason?: string;
            /** Format: int64 */
            raw_bytes: number;
            truncated?: boolean;
        };
        L7BodyResponse: {
            id: string;
            request?: components["schemas"]["L7BodyPayload"];
            response?: components["schemas"]["L7BodyPayload"];
            /** @constant */
            schema: 1;
        };
        L7ClientInfo: {
            hostname?: string;
            ifindex?: number;
            mac?: string;
            pid?: number;
            process_name?: string;
            source_ip?: string;
            source_port?: number;
        };
        L7Exchange: {
            alpn?: string;
            client?: components["schemas"]["L7ClientInfo"];
            coalesced?: boolean;
            connection_host?: string;
            connection_id?: string;
            content_type?: string;
            /** Format: double */
            duration_ms: number;
            error?: string;
            flow_id: string;
            has_request_body?: boolean;
            has_response_body?: boolean;
            host: string;
            id: string;
            /** @enum {string} */
            kind: "http" | "websocket" | "grpc";
            local_response?: boolean;
            method: string;
            /** @enum {string} */
            outcome: "ok" | "error" | "aborted" | "local_response" | "upgraded";
            path: string;
            plugin_mutated?: boolean;
            protocol: string;
            request_authority?: string;
            /** Format: int64 */
            request_bytes: number;
            request_id?: string;
            /** Format: int64 */
            response_bytes: number;
            scheme: string;
            sni?: string;
            /** Format: date-time */
            started_at: string;
            status: number;
            tls_client_random?: string;
            upstream?: components["schemas"]["L7Upstream"];
            url: string;
        };
        L7ExchangeDetail: {
            exchange: components["schemas"]["L7Exchange"];
            grpc?: components["schemas"]["L7GRPCInfo"];
            plugin_steps?: components["schemas"]["L7PluginStep"][];
            request_body_omitted?: string;
            request_body_truncated?: boolean;
            /** @description The captured request target, method, or headers are incomplete. */
            request_head_incomplete?: boolean;
            request_headers: components["schemas"]["L7Header"][];
            response_body_omitted?: string;
            response_body_truncated?: boolean;
            response_headers: components["schemas"]["L7Header"][];
            response_trailers?: components["schemas"]["L7Header"][];
            /** @constant */
            schema: 1;
            timings: components["schemas"]["L7Timings"];
            ws_frames?: components["schemas"]["L7WSFrame"][];
            ws_rx_bytes?: number;
            ws_rx_frames?: number;
            ws_tx_bytes?: number;
            ws_tx_frames?: number;
        };
        L7ExportRequest: {
            /** @description Exports retained exchanges in the supplied order. An empty array exports no entries. An unavailable selected exchange returns HTTP 409. */
            exchange_ids?: string[];
            filter?: components["schemas"]["L7Filter"];
            /** @enum {string} */
            format?: "har" | "jsonl";
            include_bodies?: boolean;
            limit?: number;
        };
        L7Filter: {
            flow_id?: string;
            hosts?: string[];
            methods?: string[];
            mutated_only?: boolean;
            outbounds?: string[];
            plugins?: string[];
            protocols?: ("http" | "h2" | "h3" | "websocket" | "grpc")[];
            search?: string;
            /** Format: date-time */
            since?: string;
            status_max?: number;
            status_min?: number;
            statuses?: number[];
            /** Format: date-time */
            until?: string;
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        L7GRPCInfo: {
            encoding?: string;
            message?: string;
            method?: string;
            request_frames: number;
            request_lengths?: number[];
            response_frames: number;
            response_lengths?: number[];
            service?: string;
            status?: string;
        };
        L7Header: {
            length?: number;
            name: string;
            redacted?: boolean;
            value: string;
        };
        L7HeaderDiff: {
            /** @enum {string} */
            action: "add" | "modify" | "remove";
            name: string;
            /** @enum {string} */
            side: "request" | "response";
        };
        L7PluginStep: {
            /** @enum {string} */
            action: "pass" | "rewrite" | "local_response" | "abort" | "error";
            /** @enum {string} */
            body_action?: "none" | "replaced" | "transformed";
            /** Format: double */
            duration_ms: number;
            error?: string;
            header_changes?: components["schemas"]["L7HeaderDiff"][];
            instance_id: string;
            local_status?: number;
            matched_scope?: string;
            rewritten_url?: string;
            type: string;
        };
        L7QueryRequest: {
            cursor?: string;
            filter?: components["schemas"]["L7Filter"];
            limit?: number;
        };
        L7QueryResponse: {
            exchanges: components["schemas"]["L7Exchange"][];
            next_cursor?: string;
            /** Format: date-time */
            observed_at: string;
            /** @constant */
            schema: 1;
            total: number;
        };
        L7Timings: {
            /** Format: double */
            dial_ms?: number;
            /** Format: double */
            plugin_req_ms?: number;
            /** Format: double */
            plugin_resp_ms?: number;
            /** Format: double */
            tls_ms?: number;
            /** Format: double */
            transfer_ms?: number;
            /** Format: double */
            ttfb_ms?: number;
        };
        L7Upstream: {
            dialer?: string;
            direct?: boolean;
            mark?: number;
            original_outbound?: string;
            outbound?: string;
            policy?: string;
            reused?: boolean;
            target?: string;
        };
        L7WSFrame: {
            /** @enum {string} */
            direction: "tx" | "rx";
            /** @enum {string} */
            encoding?: "utf8" | "base64";
            fin: boolean;
            /** @enum {string} */
            opcode: "continuation" | "text" | "binary" | "close" | "ping" | "pong";
            /** Format: int64 */
            payload_len: number;
            preview?: string;
            seq: number;
            /** Format: date-time */
            timestamp: string;
            truncated?: boolean;
        };
        /** @description Successful probe durations only. Failures and selection offsets are excluded; average_10 uses the last ten successful samples. */
        LatencyStats: {
            /**
             * Format: int64
             * @description Duration in nanoseconds.
             */
            average_10: number;
            /**
             * Format: int64
             * @description Duration in nanoseconds.
             */
            last: number;
            /**
             * Format: int64
             * @description Duration in nanoseconds.
             */
            moving_average: number;
        };
        ManagedDevice: {
            mac: string;
            /** @description Whether HTTPS modules have a MITM authority and device MITM overrides can be edited. Independent of the current override and public API certificate availability. */
            mitm_available: boolean;
            mitm_override: boolean | null;
            sets: components["schemas"]["ClientSetState"][];
        };
        MITMState: {
            ca_fingerprint: string;
            /** @description Router configuration for this device. It applies when override is null and again after the override is cleared. */
            default: boolean;
            enabled: boolean;
            override: boolean | null;
        };
        /** @description A one-minute transparent MITM challenge bound to the verified caller and current interception configuration. At most 8 challenges and observations are retained per verified MAC and 256 globally; excess creation requests return 503. Observations are not a device-wide CA trust verdict; the browser must receive and validate the matching proof over HTTPS with normal certificate verification. */
        MITMTest: {
            ca_fingerprint: string;
            /** Format: date-time */
            expires_at: string;
            id: string;
            mitm_enabled: boolean;
            mitm_observed: boolean;
            mitm_url: string;
            /** Format: date-time */
            started_at: string;
        };
        MITMTestProof: {
            ca_fingerprint: string;
            id: string;
        };
        NodeAnnotationStatus: {
            add_latency?: string;
            priority?: number | null;
            priority_conditional?: boolean;
        };
        /** @description Local connection to the first proxy, independent of destination network support. */
        NodeEgress: {
            interface?: string;
            /** @enum {integer} */
            ipversion: 0 | 4 | 6;
            mark: number;
        };
        NodeGeo: {
            address?: string;
            location: components["schemas"]["GeoLocation"];
            node_id: string;
            node_name: string;
            outbound?: string;
            resolved_ip?: string;
        };
        /**
         * @description Canonical observation state shared by status and selectors. Probe activity and physical dormancy are separate.
         * @enum {string}
         */
        NodeHealth: "unknown" | "healthy" | "confirming" | "unhealthy";
        NodeStatus: {
            address: string;
            annotation?: components["schemas"]["NodeAnnotationStatus"] | null;
            availability: components["schemas"]["Availability"];
            checks_connectivity: boolean;
            confirming_failure: boolean;
            /** @description The physical transport has been released and is not being recreated. Omitted when false; independent of group-local selection tracking. */
            dormant?: boolean;
            egress?: components["schemas"]["NodeEgress"];
            /** @description Confirmed networks whose latest probe failed; they serve no traffic until a probe succeeds. Capability stays in support. Network order: tcp4, tcp6, udp4, udp6. Omitted when no network fails. */
            failing?: boolean[];
            failure?: components["schemas"]["FailureSnapshot"];
            health: components["schemas"]["NodeHealth"];
            healthy: boolean;
            id: string;
            latency?: components["schemas"]["LatencyStats"] | null;
            name: string;
            /** Format: int64 */
            observed_session_seq: number;
            protocol: string;
            recovery: components["schemas"]["RecoverySnapshot"];
            /** Format: int64 */
            revision: number;
            selection?: components["schemas"]["SelectionStatus"];
            session_detail?: components["schemas"]["SessionStatus"];
            stats: components["schemas"]["PathStats"];
            subtag: string;
            /** @description Network order: tcp4, tcp6, udp4, udp6. */
            support: ("unknown" | "confirmed" | "unsupported")[];
        };
        ObserveCapabilities: {
            /** @description Configured completed-flow capacity. The default of zero uses on-demand collection and streams completed flows without retaining them. A positive capacity keeps bounded observation history between subscribers. */
            flow_history_size: number;
            generation: number;
            geoip: components["schemas"]["ObserveGeoIPCapability"];
            inspect_enabled: boolean;
            /** @description Configuration or a runtime administrator setting permits kernel telemetry when flow collection is active. */
            kernel_flow_events_configured: boolean;
            /** @description Kernel flow telemetry is currently enabled on the active control plane. */
            kernel_flow_events_enabled: boolean;
            /** @description Current failure applying kernel flow capture or running its event reader. */
            kernel_flow_events_error?: string;
            /** @description The active control plane supports kernel flow telemetry. */
            kernel_flow_events_supported: boolean;
            keylog_enabled: boolean;
            mitm_enabled: boolean;
            /** @constant */
            schema: 1;
            windows: ("1m" | "15m" | "1h" | "24h" | "all")[];
        };
        ObserveDNSSummary: {
            /** Format: double */
            avg_ms?: number;
            by_rcode?: {
                [key: string]: number;
            };
            by_upstream?: {
                [key: string]: number;
            };
            cache_hits: number;
            errors: number;
            /** Format: double */
            p95_ms?: number;
            queries: number;
        };
        ObserveGeoCityStat: {
            /** Format: int64 */
            active_flows: number;
            city?: string;
            download_bytes: number;
            flows: number;
            /** Format: double */
            latitude: number;
            /** Format: double */
            longitude: number;
            target_count?: number;
            top_targets?: components["schemas"]["ObserveGeoTarget"][];
            upload_bytes: number;
        };
        ObserveGeoIPCapability: {
            available: boolean;
            build_epoch?: number;
            database_type?: string;
            has_asn: boolean;
            has_city: boolean;
            has_coords: boolean;
            /** @enum {string} */
            source: "mmdb" | "geoip_dat" | "none";
        };
        ObserveGeoStat: {
            /** Format: int64 */
            active_flows: number;
            blocked_flows: number;
            cities?: components["schemas"]["ObserveGeoCityStat"][];
            continent_code?: string;
            country_code: string;
            country_name: string;
            direct_flows: number;
            download_bytes: number;
            flows: number;
            /** Format: double */
            latitude: number;
            /** Format: double */
            longitude: number;
            proxy_flows: number;
            target_count?: number;
            top_targets?: components["schemas"]["ObserveGeoTarget"][];
            upload_bytes: number;
        };
        ObserveGeoTarget: {
            /** Format: int64 */
            active_flows: number;
            bytes: number;
            flows: number;
            label: string;
            /** @enum {string} */
            verdict?: "direct" | "proxy" | "block";
        };
        /** @description Unfiltered traffic counters from the Store. Finite windows include only whole sampled intervals within the window. Without until the bytes are process totals. */
        ObserveGlobalBytes: {
            download_bytes: number;
            /** @description Some counters are unavailable within the returned interval. */
            incomplete?: boolean;
            /** Format: date-time */
            since?: string;
            /** Format: date-time */
            until?: string;
            upload_bytes: number;
        };
        ObserveSeriesPoint: {
            /** Format: int64 */
            active_connections: number;
            blocked_flows: number;
            direct_download_bps: number;
            direct_upload_bps: number;
            download_bps: number;
            error_flows?: number;
            incomplete?: boolean;
            mitm_download_bps?: number;
            mitm_upload_bps?: number;
            new_flows: number;
            proxy_download_bps: number;
            proxy_upload_bps: number;
            /** Format: date-time */
            timestamp: string;
            upload_bps: number;
        };
        ObserveSettingsRequest: {
            /** @description Allow kernel flow telemetry during demand-driven or explicitly retained collection. False disables kernel telemetry even with eligible subscribers. */
            kernel_flow_events?: boolean;
        };
        ObserveStatsRequest: {
            filter?: components["schemas"]["FlowFilter"];
            top_k?: number;
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        ObserveStatsResponse: {
            arcs?: components["schemas"]["ObserveTrafficArc"][];
            /** @description Last flow completion at the snapshot boundary. Present only when the snapshot excludes completed flows. */
            completed_through?: number;
            dns?: components["schemas"]["ObserveDNSSummary"];
            generation: number;
            geo: components["schemas"]["ObserveGeoStat"][];
            global_bytes?: components["schemas"]["ObserveGlobalBytes"];
            inbound_probes?: components["schemas"]["InboundProbeSummary"];
            /**
             * Format: date-time
             * @description Start of continuous kernel flow event collection. Omitted while collection is off.
             */
            kernel_flow_events_since?: string;
            local_origin?: components["schemas"]["GeoLocation"];
            node_locations: components["schemas"]["NodeGeo"][];
            /** Format: date-time */
            observed_at: string;
            /** @constant */
            schema: 1;
            series: components["schemas"]["ObserveSeriesPoint"][];
            series_scoped?: boolean;
            step_seconds: number;
            summary: components["schemas"]["ObserveStatsSummary"];
            top_devices: components["schemas"]["ObserveTopEntry"][];
            top_domains: components["schemas"]["ObserveTopEntry"][];
            top_nodes: components["schemas"]["ObserveTopEntry"][];
            top_outbounds: components["schemas"]["ObserveTopEntry"][];
            top_processes: components["schemas"]["ObserveTopEntry"][];
            top_rules?: components["schemas"]["ObserveTopEntry"][];
            /** @enum {string} */
            window: "1m" | "15m" | "1h" | "24h" | "all";
            /** @description Some flow records or byte increments covering the requested window are no longer retained. */
            window_bytes_incomplete?: boolean;
        };
        /** @description Flow byte totals and breakdowns describe retained observations. See global_bytes for unfiltered Store totals. */
        ObserveStatsSummary: {
            /** Format: int64 */
            active_connections: number;
            active_devices: number;
            /** Format: double */
            avg_dial_ms?: number;
            /** Format: double */
            avg_dns_ms?: number;
            blocked_flows: number;
            countries: number;
            direct_download_bytes: number;
            direct_flows: number;
            direct_upload_bytes: number;
            dns_cache_hits?: number;
            dns_errors?: number;
            dns_queries?: number;
            download_bytes: number;
            download_rate_bps: number;
            error_flows?: number;
            /** Format: int64 */
            inbound_active_flows?: number;
            inbound_download_bytes?: number;
            inbound_download_rate_bps?: number;
            inbound_flows?: number;
            inbound_upload_bytes?: number;
            inbound_upload_rate_bps?: number;
            mitm_download_bytes?: number;
            mitm_flows: number;
            mitm_upload_bytes?: number;
            proxy_download_bytes: number;
            proxy_flows: number;
            proxy_upload_bytes: number;
            total_flows: number;
            upload_bytes: number;
            upload_rate_bps: number;
        };
        ObserveStreamEvent: {
            dns?: components["schemas"]["DNSQueryRecord"];
            dropped?: number;
            flow?: components["schemas"]["FlowRecord"];
            /** @description For flow_remove, the retained flow whose corrected metadata no longer matches this subscription. */
            flow_id?: string;
            /** @description When true the snapshot includes every matching active flow. */
            flow_snapshot_active_complete?: boolean;
            flows?: components["schemas"]["FlowRecord"][];
            generation?: number;
            /** @description Recording state and counters for the Capture panel. */
            keylog_status?: components["schemas"]["KeylogStatus"];
            l7?: components["schemas"]["L7Exchange"];
            /** @description For flow_batch, retained flow IDs whose corrected metadata no longer matches this subscription. */
            removed_flow_ids?: string[];
            seq: number;
            stats?: components["schemas"]["ObserveStatsResponse"];
            /** Format: date-time */
            timestamp: string;
            topology?: components["schemas"]["TopologyResponse"];
            /** @enum {string} */
            type: "flow_open" | "flow_update" | "flow_close" | "flow_remove" | "flow_batch" | "flow_snapshot" | "topology" | "stats" | "l7" | "dns" | "keylog_status" | "reload" | "heartbeat" | "dropped";
        };
        ObserveStreamRequest: {
            /** @description Optional server-side coalescing window in milliseconds for flow events. Zero sends immediate per-event frames. */
            batch_ms?: number;
            channels?: ("flows" | "topology" | "stats" | "l7" | "dns" | "keylog_status")[];
            dns_filter?: components["schemas"]["DNSFilter"];
            filter?: components["schemas"]["FlowFilter"];
            l7_filter?: components["schemas"]["L7Filter"];
            snapshot?: boolean;
            throttle_ms?: number;
            /** @description Maximum entries per stats breakdown (default 10). */
            top_k?: number;
            topology_column_limits?: {
                [key: string]: number;
            };
            topology_max_nodes?: number;
            /**
             * @description Statistics and topology window, and default for flow, DNS, and L7 filters when their windows are omitted.
             * @enum {string}
             */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        ObserveTopEntry: {
            /** Format: int64 */
            active_flows: number;
            blocked_flows?: number;
            client_sets?: string[];
            country_code?: string;
            download_bytes: number;
            download_rate_bps?: number;
            flows: number;
            key: string;
            label: string;
            rule?: components["schemas"]["FlowRuleSelector"];
            sublabel?: string;
            upload_bytes: number;
            upload_rate_bps?: number;
        };
        /** @description Endpoints are in connection order. Upload and download byte counts are relative to the router. */
        ObserveTrafficArc: {
            /** Format: int64 */
            active_flows: number;
            dest_city?: string;
            dest_country: string;
            /** Format: double */
            dest_lat: number;
            /** Format: double */
            dest_lon: number;
            /** @enum {string} */
            direction: "outbound" | "inbound";
            download_bytes: number;
            flows: number;
            source_city?: string;
            source_country?: string;
            /** Format: double */
            source_lat: number;
            /** Format: double */
            source_lon: number;
            target_count?: number;
            top_targets?: components["schemas"]["ObserveGeoTarget"][];
            upload_bytes: number;
            /** @enum {string} */
            verdict: "direct" | "proxy" | "block";
            via_city?: string;
            via_country?: string;
            /** Format: double */
            via_lat?: number;
            /** Format: double */
            via_lon?: number;
            via_node_id?: string;
            via_node_name?: string;
        };
        Operation: {
            error?: string;
            /** Format: date-time */
            finished_at?: string;
            id: string;
            /** @enum {string} */
            kind: "reload" | "suspend" | "refresh";
            progress?: string;
            /** Format: date-time */
            queued_at: string;
            result?: string;
            /** Format: date-time */
            started_at?: string;
            /** @enum {string} */
            state: "queued" | "running" | "completed" | "failed" | "canceled";
            /** @enum {string} */
            trigger: "api" | "automatic";
        };
        OperationRequest: {
            /** @description Abort established connections during reload or suspend; invalid for refresh. */
            abort?: boolean;
            /** @description Local reload only. Select an open executable descriptor of the authenticated Unix peer and force replacement. Requires executable_pid. Keep the descriptor open until submission returns. */
            executable_fd?: number;
            /** @description Local reload only. Must match the authenticated Unix peer PID. By default compare that process's executable contents with the daemon; replace the process if different. Omit for configuration-only reload. */
            executable_pid?: number;
            /** @enum {string} */
            kind: "reload" | "suspend" | "refresh";
            /** @description Force local process replacement even when the executable matches. Requires executable_pid. Replacement closes old connections before same-PID exec and rebuilds the runtime under blocking guards. */
            replace?: boolean;
        };
        PathStats: {
            /** Format: int64 */
            active_connections: number;
            /** @description Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            download_bytes: number;
            history: components["schemas"]["TrafficHistory"];
            /** Format: int64 */
            total_connections: number;
            /** @description Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            upload_bytes: number;
        };
        PluginInstanceStatus: {
            /**
             * Format: int64
             * @description Number of HTTP scopes declared by the instantiated plugin. Disabled instances do not evaluate Plan and report zero.
             */
            declared_scopes: number;
            /** Format: int64 */
            destination_rules: number;
            /** @description Administrator-only plugin-defined JSON report, omitted for user and anonymous LAN access. Its schema belongs to the plugin; reports exclude configuration credentials but can contain private script output. */
            details?: unknown;
            /** @description Enabled flag from the accepted configuration. Disabled instances are not instantiated and do not prepare resources. */
            enabled: boolean;
            /** @description Effective scopes can participate in HTTP processing. This does not guarantee that a device is intercepted or that background tasks are healthy. */
            http_active: boolean;
            /** @description Empty when HTTP processing is active; otherwise disabled, no_scopes, mitm_disabled, prepared, draining, or unavailable. */
            http_reason: string;
            id: string;
            /**
             * Format: int64
             * @description Number of effective HTTP scopes after applying the host-wide HTTP enablement setting.
             */
            scopes: number;
            state: string;
            type: string;
        };
        ProbeRequest: {
            /** @description Path ID within that outbound. Empty or omitted probes every path once. */
            node_id?: string;
            /** @description Name of an instantiated, checked outbound. Applies to selector and automatic policies, and checked direct-node targets. */
            outbound: string;
        };
        ProbeResponse: {
            /** @description Accepted targets, including requests coalesced with queued/running checks. Acceptance is not a health result. */
            node_ids: string[];
            outbound: string;
        };
        RecoverySnapshot: {
            action?: string;
            /** Format: int64 */
            attempt: number;
            blocked_by?: string;
            executor?: string;
            /** @enum {string} */
            phase: "cleanup" | "waiting_dependency" | "queued" | "backoff" | "connecting" | "verifying" | "ready" | "blocked" | "stopped";
            /**
             * Format: date-time
             * @description Actual timer deadline, present only during backoff. Omitted when no retry timer is owned.
             */
            retry_at?: string;
            verification: string;
        };
        /** @description Unsigned resource identifiers; generations are comparable only within the same owner and resource. */
        ResourceRef: {
            /** Format: int64 */
            generation: number;
            /** Format: int64 */
            owner_id: number;
            /** Format: int64 */
            resource_id: number;
        };
        ResourceRefreshStatus: {
            /** Format: date-time */
            next_check?: string;
            operation?: components["schemas"]["Operation"];
        };
        SavedSelectorSelection: {
            /** @description Saved logical path name, including its entrance choice. */
            name: string;
            /**
             * @description Missing or ambiguous preferences remain saved while the startup choice is used temporarily.
             * @enum {string}
             */
            status: "matched" | "missing" | "ambiguous";
        };
        SelectionStatus: {
            degraded: boolean;
            /**
             * Format: int64
             * @description Required recovery observation duration, in nanoseconds.
             */
            failure_recovery: number;
            /** Format: date-time */
            measured_at?: string;
            priority: number;
            /**
             * Format: int64
             * @description Successfully verified observation time, in nanoseconds.
             */
            recovery_elapsed: number;
            /**
             * Format: int64
             * @description Selection score in nanoseconds; may be negative.
             */
            score: number;
            /**
             * @description Group-local scheduling role. Standby paths may still be monitored by another group; active operations are reported by recovery.
             * @enum {string}
             */
            tracking: "selected" | "monitoring" | "standby";
        };
        SelectionSwitches: {
            /** Format: int64 */
            failovers_24h: number;
            /** Format: int64 */
            failovers_total: number;
            /** Format: date-time */
            last_failover_at?: string;
            /** Format: date-time */
            last_switch_at?: string;
            /** Format: int64 */
            manual_switches_24h: number;
            /** Format: int64 */
            manual_switches_total: number;
            /** Format: int64 */
            recent_24h: number;
            /** Format: int64 */
            reselects_24h: number;
            /** Format: int64 */
            reselects_total: number;
            /** Format: int64 */
            total: number;
        };
        SelectNodeRequest: {
            node_id: string;
        };
        SelectorNode: {
            /**
             * Format: date-time
             * @description Completion time of the last test; absent before the first completed test. Untracked results are historical.
             */
            checked_at?: string;
            /** @description A test is queued/running, or the monitored node awaits its initial check. Untested dormant nodes are not checking. */
            checking: boolean;
            egress?: components["schemas"]["NodeEgress"];
            health: components["schemas"]["NodeHealth"];
            healthy: boolean;
            id: string;
            latency_ms?: number | null;
            name: string;
            tested: boolean;
            /** @description Automatic connectivity checks are enabled. */
            tracking: boolean;
        };
        SelectorsResponse: {
            admin_enabled: boolean;
            /**
             * @description User or administrator Bearer credentials, anonymous verified LAN user access, or local Unix administration.
             * @enum {string}
             */
            auth_mode: "user_key" | "admin_key" | "lan" | "unix";
            selectors: components["schemas"]["SelectorState"][];
        };
        SelectorState: {
            /** @description Present only for an explicitly indexed selector(n). Plain selector has no configured default and cannot be reset. */
            default_node_id?: string;
            name: string;
            node_id: string;
            nodes: components["schemas"]["SelectorNode"][];
            /** @description A saved preference exists, including when it is temporarily missing or ambiguous. */
            overridden: boolean;
            saved_selection?: components["schemas"]["SavedSelectorSelection"];
            /** @description Read-only group track_all configuration. False by default: only the selected node is monitored. Configure the file and reload to change it. */
            track_all: boolean;
        };
        Session: {
            /** Format: date-time */
            expires_at: string;
            /** @enum {string} */
            role: "user" | "admin";
        };
        SessionContext: {
            admin_enabled: boolean;
            /** @enum {string} */
            auth_mode: "user_key" | "admin_key" | "lan" | "unix";
            features: components["schemas"]["SessionFeatures"];
            /** @description Opaque observation-cache scope for this authenticated administrator browser session and daemon process. */
            observe_cache_scope?: string;
        };
        SessionFeatures: {
            moon: boolean;
        };
        SessionStatus: {
            accepting: boolean;
            /** Format: int64 */
            episode_id: number;
            /** Format: int64 */
            readiness_version: number;
            recovery_required: boolean;
            resource: components["schemas"]["ResourceRef"];
            /** Format: int64 */
            seq: number;
            /** @enum {string} */
            state: "disconnected" | "connecting" | "connected" | "closed";
            /** Format: int64 */
            usable_capacity: number;
        };
        SetMITMRequest: {
            enabled: boolean;
        };
        StatusSnapshot: {
            /** @description Process-wide body buffer budget, present even when no plugin instances are active. */
            buffer_memory: components["schemas"]["BufferMemoryStatus"];
            /** @description Plugin types registered by the running daemon, sorted by name and independent of instance configuration. Excludes the system MITM diagnostic plugin. */
            compiled_plugins: string[];
            /**
             * Format: int64
             * @description Process-lifetime count of no-connectivity fallbacks to direct established in userspace; excludes fallback flows forwarded directly by eBPF. Preserved across reloads. Not a per-path or per-node counter.
             */
            direct_fallback_connections: number;
            groups: components["schemas"]["GroupStatus"][];
            /** @description Observed kernel-direct payload bytes, already included in stats and networks. Omitted before the first successful sample. Does not count connections. */
            kernel_direct?: components["schemas"]["TrafficStats"];
            /** Format: date-time */
            last_reload_at: string;
            /** @description Network order: tcp4, tcp6, udp4, udp6. Traffic includes observed kernel-direct payload; connection counts cover userspace only. */
            networks: components["schemas"]["PathStats"][];
            plugins?: components["schemas"]["PluginInstanceStatus"][];
            /**
             * Format: int64
             * @constant
             */
            schema: 19;
            /** Format: date-time */
            started_at: string;
            /** @description Process totals. Traffic includes observed kernel-direct payload; connection counts cover userspace only. */
            stats: components["schemas"]["PathStats"];
            tables: components["schemas"]["TableUsage"][];
            /**
             * Format: int64
             * @description Server-observed elapsed time since started_at in nanoseconds, from the process statistics clock; preserved across reloads.
             */
            uptime: number;
            version: string;
        };
        /** @description The highest-priority current issue for a table, computed by the server from the same status snapshot. */
        TableAlert: {
            /** @enum {string} */
            level: "warning" | "degraded";
            message: string;
        };
        /** @description Shared snapshot of kernel tables and userspace resource pools, including the domain registry. A full evicting table is normal; reject means new entries cannot be admitted. */
        TableUsage: {
            alert?: components["schemas"]["TableAlert"];
            breakdown?: components["schemas"]["TableUsageBreakdown"] | null;
            /**
             * Format: int64
             * @description Complete IP states with a nonzero domain bitmap before kernel capacity selection. Incomplete registry buckets are not included.
             */
            candidates?: number;
            /** @description When nonempty, used is unavailable and must not be rendered as zero usage or 0%. */
            error?: string;
            /**
             * Format: int64
             * @description Capacity in the same units as used: an estimated retention memory budget in bytes for domain-registry, entries or resources otherwise. Zero means no capacity limit.
             */
            limit: number;
            name: string;
            /**
             * @description Capacity behavior: evict existing entries (LRU), reject new entries, omit excess registry pairs or kernel projection candidates, or retain without a capacity limit.
             * @enum {string}
             */
            on_full: "evict" | "reject" | "omit" | "unlimited";
            /** @description Pending kernel projection updates or removals. */
            pending?: number;
            /**
             * @description Where the table or resource pool is maintained.
             * @enum {string}
             */
            scope: "kernel" | "userspace";
            /**
             * Format: int64
             * @description Estimated retained history bytes (not RSS) for domain-registry, resident IP entries for domain-kernel, and current entries or resources otherwise. Unavailable when error is nonempty.
             */
            used: number;
        };
        TableUsageBreakdown: {
            /**
             * Format: int64
             * @description Distinct retained domain names, including evidence not projected into the kernel.
             */
            domains: number;
            /** @description Pairs removed by time-based GC, cumulative across reload and reset on cold start. Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            gc: number;
            /** @description Current registry buckets with incomplete DNS pair history. */
            incomplete_buckets: number;
            /**
             * Format: int64
             * @description Distinct retained IPs across all domains; equals ipv4 + ipv6. A shared IP counts once.
             */
            ips: number;
            /**
             * Format: int64
             * @description Distinct retained IPv4 addresses, not domain-IP pairs.
             */
            ipv4: number;
            /**
             * Format: int64
             * @description Distinct retained IPv6 addresses, not domain-IP pairs.
             */
            ipv6: number;
            /** @description Pair omission events, including repeated omissions of the same pair, cumulative across reload and reset on cold start. Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            omitted_pairs: number;
            /**
             * Format: int64
             * @description Retained domain-IP pairs, independently of their estimated memory use.
             */
            pairs: number;
        };
        /** @description Byte counts sum the lifetime counters of the flows selected by the window. */
        TopologyEdge: {
            /** Format: int64 */
            active_flows: number;
            blocked_flows?: number;
            bridge_port?: string;
            /** @enum {string} */
            datapath?: "kernel" | "userspace" | "mitm" | "mixed";
            /** @enum {string} */
            direction?: "outbound" | "inbound" | "mixed";
            download_bytes: number;
            download_rate_bps: number;
            egress_interface?: string;
            id: string;
            interface?: string;
            /** Format: double */
            latency_ms?: number;
            mitm_flows?: number;
            ports?: components["schemas"]["TopologyPort"][];
            rules?: string[];
            source: string;
            target: string;
            total_flows: number;
            upload_bytes: number;
            upload_rate_bps: number;
            /** @enum {string} */
            verdict?: "direct" | "proxy" | "block" | "mitm" | "mixed";
        };
        TopologyInterface: {
            /** Format: int64 */
            active_flows?: number;
            bridge_ports?: number[];
            download_bytes?: number;
            download_rate_bps?: number;
            ifindex: number;
            inbound_flows?: number;
            /** @enum {string} */
            kind: "bridge" | "ethernet" | "wifi" | "veth" | "vlan" | "wireguard" | "ppp" | "tun" | "bond" | "loopback" | "macvlan" | "ipvlan" | "vxlan" | "gre" | "gretap" | "ip6gre" | "ip6tnl" | "sit" | "xfrm" | "dummy" | "other";
            master_ifindex?: number;
            master_name?: string;
            name: string;
            /** @enum {string} */
            role?: "lan" | "wan" | "local";
            total_flows?: number;
            up?: boolean;
            upload_bytes?: number;
            upload_rate_bps?: number;
        };
        /** @description Byte counts sum the lifetime counters of the flows selected by the window. */
        TopologyNode: {
            /** Format: int64 */
            active_flows: number;
            blocked_flows?: number;
            bridge_port?: string;
            bridge_vlan?: number;
            collapsed_count?: number;
            /** @enum {string} */
            column: "source" | "policy" | "mitm" | "outbound" | "destination";
            /** @enum {string} */
            direction?: "outbound" | "inbound" | "mixed";
            download_bytes: number;
            download_rate_bps: number;
            egress_interface?: string;
            geo?: components["schemas"]["GeoLocation"];
            /** @enum {string} */
            health?: "healthy" | "warning" | "degraded" | "unknown";
            id: string;
            interface?: string;
            /** @enum {string} */
            kind: "device" | "process" | "policy" | "rule" | "mitm" | "outbound" | "node" | "direct" | "block" | "inbound" | "local" | "domain" | "country" | "ip" | "collapsed";
            label: string;
            mitm_flows?: number;
            /** @enum {string} */
            origin?: "lan" | "local" | "daemon" | "wan";
            ports?: components["schemas"]["TopologyPort"][];
            rule?: components["schemas"]["FlowRuleSelector"];
            sublabel?: string;
            tags?: string[];
            total_flows: number;
            upload_bytes: number;
            upload_rate_bps: number;
        };
        TopologyPort: {
            /** Format: int64 */
            active_flows?: number;
            flows: number;
            l7?: string;
            port: number;
            /** @enum {string} */
            protocol: "tcp" | "udp";
        };
        TopologyRequest: {
            column_limits?: {
                [key: string]: number;
            };
            filter?: components["schemas"]["FlowFilter"];
            max_nodes?: number;
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h" | "all";
        };
        TopologyResponse: {
            /** @description Source edges aggregated from the same flows without the policy hop. Use these in place of edges incident to a policy node. */
            contracted_edges?: components["schemas"]["TopologyEdge"][];
            edges: components["schemas"]["TopologyEdge"][];
            generation: number;
            inbound_probes?: components["schemas"]["InboundProbeSummary"];
            /** @description Linux network interfaces and bridge member ports with observed traffic totals. */
            interfaces?: components["schemas"]["TopologyInterface"][];
            nodes: components["schemas"]["TopologyNode"][];
            /** Format: date-time */
            observed_at: string;
            /** @constant */
            schema: 1;
            /** @enum {string} */
            window: "1m" | "15m" | "1h" | "24h" | "all";
        };
        TrafficHistory: {
            /** @description Oldest first; completed 5-second averages in bytes/second. Both directions have equal length, 0–12 samples. */
            download_bytes_per_second: number[];
            /** @description Optional mask aligned with both rates, oldest first. True means the sample is incomplete and must not be used for rate comparisons. Omitted when all samples are complete. */
            incomplete_samples?: boolean[];
            /** @description Oldest first; completed 5-second averages in bytes/second. Both directions have equal length, 0–12 samples. */
            upload_bytes_per_second: number[];
        };
        TrafficSeriesPoint: {
            /** Format: int64 */
            active_connections: number;
            direct_download_bps: number;
            direct_upload_bps: number;
            download_bps: number;
            incomplete?: boolean;
            proxy_download_bps: number;
            proxy_upload_bps: number;
            /** Format: date-time */
            timestamp: string;
            upload_bps: number;
        };
        TrafficSeriesRequest: {
            /** @enum {string} */
            window?: "1m" | "15m" | "1h" | "24h";
        };
        TrafficSeriesResponse: {
            /** Format: int64 */
            active_connections: number;
            download_bytes: number;
            download_rate_bps: number;
            /** Format: date-time */
            observed_at: string;
            peak_download_bps: number;
            peak_upload_bps: number;
            /** @constant */
            schema: 1;
            series: components["schemas"]["TrafficSeriesPoint"][];
            step_seconds: number;
            /** Format: int64 */
            total_connections: number;
            upload_bytes: number;
            upload_rate_bps: number;
            /** @enum {string} */
            window: "1m" | "15m" | "1h" | "24h";
        };
        TrafficStats: {
            /** @description Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            download_bytes: number;
            history: components["schemas"]["TrafficHistory"];
            /** @description Unsigned 64-bit count; JavaScript clients must account for integer precision above 2^53-1. */
            upload_bytes: number;
        };
    };
    responses: {
        /** @description 400 invalid request; 401 missing/incorrect configured API key or invalid/expired session; 403 forbidden or unverified LAN identity when no API key is configured; 404 absent resource; 405 unsupported method; 409 CA changed; 413 body over endpoint limit (1 KiB, or 64 KiB for diagnostics); 415 wrong media type; 500 persistence failure; 503 starting/reloading. Route/method errors and missing certificates may be plain text. */
        Error: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": {
                    error: string;
                };
                "text/plain": string;
            };
        };
    };
    parameters: {
        /** @description Opaque observed L7 exchange identifier. */
        ExchangeID: string;
        /** @description Opaque observed flow identifier. */
        FlowID: string;
        /** @description Nonzero unicast Ethernet MAC. */
        MAC: string;
        Name: string;
    };
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    getCertificate: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Certificate"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    startCertificateTest: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Test created */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["CertificateTest"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    verifyCertificateTest: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Fresh-handshake proof */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["CertificateTest"];
                };
            };
            /** @description Retry on a new TLS connection */
            409: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            default: components["responses"]["Error"];
        };
    };
    getDevice: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    setMITM: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
                /** @description Current CA SHA-256 fingerprint. */
                "X-Dae-MITM": string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SetMITMRequest"];
            };
        };
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    resetMITM: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
                /** @description Current CA SHA-256 fingerprint. */
                "X-Dae-MITM": string;
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    startMITMTest: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Challenge created, expires in one minute */
            201: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["MITMTest"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getMITMTest: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Current observation; 404 for expired, replaced or foreign challenges */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["MITMTest"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    joinSet: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description URL-encoded name, including any slash. */
                name: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    leaveSet: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description URL-encoded name, including any slash. */
                name: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getDeviceStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DeviceStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getDeviceTrafficSeries: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["TrafficSeriesRequest"];
            };
        };
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TrafficSeriesResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveCapabilities: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Observability capabilities */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ObserveCapabilities"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    queryObserveDNS: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["DNSQueryRequest"];
            };
        };
        responses: {
            /** @description Matching DNS query records */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["DNSQueryResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    clearObserveFlows: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Count of cleared records */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FlowClearResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveFlow: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed flow identifier. */
                id: components["parameters"]["FlowID"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Flow detail */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FlowDetailResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    explainObserveFlow: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description Opaque observed flow identifier. */
                id: components["parameters"]["FlowID"];
            };
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["FlowExplainRequest"];
            };
        };
        responses: {
            /** @description Historical rule attribution and live policy explanation */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FlowExplainResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    exportObserveFlows: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["FlowExportRequest"];
            };
        };
        responses: {
            /** @description Exported flow records */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/x-ndjson": string;
                    "text/csv": string;
                };
            };
            default: components["responses"]["Error"];
        };
    };
    queryObserveFlows: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["FlowQueryRequest"];
            };
        };
        responses: {
            /** @description Matching flows */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["FlowQueryResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveInspect: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description MITM L7 inspect status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["InspectStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    updateObserveInspect: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["InspectUpdateRequest"];
            };
        };
        responses: {
            /** @description Updated MITM L7 inspect status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["InspectStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveKeylog: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description TLS keylog status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KeylogStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    updateObserveKeylog: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["KeylogUpdateRequest"];
            };
        };
        responses: {
            /** @description Updated TLS keylog status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KeylogStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    clearObserveKeylog: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Cleared TLS keylog status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["KeylogStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    exportObserveKeylog: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["KeylogExportRequest"];
            };
        };
        responses: {
            /** @description NSS Key Log formatted secrets */
            200: {
                headers: {
                    "Cache-Control"?: "no-store";
                    "Content-Disposition"?: string;
                    [name: string]: unknown;
                };
                content: {
                    "text/plain": string;
                };
            };
            default: components["responses"]["Error"];
        };
    };
    streamObserveKeylog: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["KeylogStreamRequest"];
            };
        };
        responses: {
            /** @description Live NSS TLS keylog stream */
            200: {
                headers: {
                    "Cache-Control"?: "no-store";
                    [name: string]: unknown;
                };
                content: {
                    "text/event-stream": string;
                    "text/plain": string;
                };
            };
            default: components["responses"]["Error"];
        };
    };
    clearObserveL7: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Updated MITM L7 inspect status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["InspectStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveL7Exchange: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed L7 exchange identifier. */
                id: components["parameters"]["ExchangeID"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description L7 exchange detail */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["L7ExchangeDetail"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveL7Body: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                /** @description Opaque observed L7 exchange identifier. */
                id: components["parameters"]["ExchangeID"];
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Captured request and response body payloads */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["L7BodyResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    exportObserveL7: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["L7ExportRequest"];
            };
        };
        responses: {
            /** @description Exported L7 exchanges */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": string;
                    "application/x-ndjson": string;
                };
            };
            409: components["responses"]["Error"];
            default: components["responses"]["Error"];
        };
    };
    queryObserveL7: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["L7QueryRequest"];
            };
        };
        responses: {
            /** @description Matching L7 exchanges */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["L7QueryResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    updateObserveSettings: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ObserveSettingsRequest"];
            };
        };
        responses: {
            /** @description Updated observability capabilities */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ObserveCapabilities"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveStats: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ObserveStatsRequest"];
            };
        };
        responses: {
            /** @description Multi-window observability statistics */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ObserveStatsResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    streamObserve: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ObserveStreamRequest"];
            };
        };
        responses: {
            /** @description Server-Sent Events stream of ObserveStreamEvent JSON frames */
            200: {
                headers: {
                    /** @description Daemon timestamp at the start of this subscription, used to filter pre-subscription flow history. */
                    "X-Dae-Stream-Started-At"?: string;
                    [name: string]: unknown;
                };
                content: {
                    "text/event-stream": string;
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getObserveTopology: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["TopologyRequest"];
            };
        };
        responses: {
            /** @description Topology graph snapshot */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TopologyResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    submitOperation: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
                /** @description Local reload only. Stream stages and replacement startup logs to an anonymous pipe opened by the authenticated Unix peer. Requires executable_pid. Keep the descriptor open until submission returns. Read newline-delimited records: a leading ASCII record separator (0x1e) marks a stage update; other lines are logs. Output is best effort; poll the operation for its result. */
                "X-Dae-Reload-Log-FD"?: number;
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["OperationRequest"];
            };
        };
        responses: {
            /** @description Operation queued */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Operation"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    operation: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Operation status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Operation"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    invokePluginAction: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description Slash-separated plugin action name (for example scripts/run or store/migrate). */
                action: string;
                instance: string;
            };
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": unknown;
            };
        };
        responses: {
            /** @description Action completed synchronously */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": unknown;
                };
            };
            /** @description Action accepted for asynchronous execution */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": unknown;
                };
            };
            /** @description Action completed with no response body */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
            default: components["responses"]["Error"];
        };
    };
    probe: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["ProbeRequest"];
            };
        };
        responses: {
            /** @description Probe targets accepted */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ProbeResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    resourceRefreshStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Resource refresh status */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["ResourceRefreshStatus"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    refreshResources: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Resource refresh queued */
            202: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Operation"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getSelectors: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SelectorsResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    selectNode: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description URL-encoded name, including any slash. */
                group: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": components["schemas"]["SelectNodeRequest"];
            };
        };
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SelectorState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    resetSelector: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path: {
                /** @description URL-encoded name, including any slash. */
                group: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SelectorState"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getSessionContext: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Current management identity and available features */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["SessionContext"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    login: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Session metadata with the credential in Set-Cookie only. */
            200: {
                headers: {
                    /** @description __Host-dae-session; Path=/; Secure; HttpOnly; SameSite=Strict; Expires set to the absolute session deadline. */
                    "Set-Cookie"?: string;
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["Session"];
                };
            };
        };
    };
    logout: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Session cookie expired with Set-Cookie */
            204: {
                headers: {
                    [name: string]: unknown;
                };
                content?: never;
            };
        };
    };
    getStatus: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["StatusSnapshot"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    getTrafficSeries: {
        parameters: {
            query?: never;
            header: {
                "X-Dae-API": "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                "application/json": components["schemas"]["TrafficSeriesRequest"];
            };
        };
        responses: {
            /** @description Success */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": components["schemas"]["TrafficSeriesResponse"];
                };
            };
            default: components["responses"]["Error"];
        };
    };
    pprofIndex: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofAllocs: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofBlock: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofCmdline: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofGoroutine: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofHeap: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofMutex: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofProfile: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofSymbol: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Symbol count and resolved names. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "text/plain": string;
                };
            };
        };
    };
    pprofSymbolLookup: {
        parameters: {
            query?: never;
            header?: {
                /** @description Required with a session cookie. */
                "X-Dae-API"?: "1";
            };
            path?: never;
            cookie?: never;
        };
        requestBody?: {
            content: {
                /** @example 0x1+0x2 */
                "application/octet-stream": string;
            };
        };
        responses: {
            /** @description Symbol count and resolved names. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "text/plain": string;
                };
            };
        };
    };
    pprofThreadcreate: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    pprofTrace: {
        parameters: {
            query?: {
                debug?: number;
                gc?: number;
                seconds?: number;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Standard Go profiling output. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/octet-stream": string;
                };
            };
        };
    };
    metrics: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Existing process and plugin metrics. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "text/plain": string;
                };
            };
        };
    };
}
