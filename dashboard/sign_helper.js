async function signedFetch(path, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();

    // Parse outgoing JSON correctly
    let bodyObj = null;
    if (opts.body) {
        try {
            bodyObj = JSON.parse(opts.body);
        } catch (e) {
            bodyObj = opts.body; // if already object
        }
    }

    // Sign request
    const sig = await clientSignRequest(method, path, bodyObj);

    // Attach signature headers
    opts.headers = Object.assign({}, opts.headers || {}, {
        "X-Demo-HMAC": sig.hmac,
        "X-Demo-Token": sig.token,
        "Content-Type": "application/json"
    });

    // Always send real JSON object
    if (bodyObj !== null) {
        opts.body = JSON.stringify(bodyObj);
    }

    return fetch(path, opts);
}
