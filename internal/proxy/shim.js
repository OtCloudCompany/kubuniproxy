// KubuniProxy browser shim. Injected at the top of every proxied page, it
// sends URLs that scripts build at run time (fetch, XHR, dynamically set
// links and sources) through the proxy, mapping hosts exactly as the server
// does (docs/decisions/0011). The server fills in the configuration below.
(function () {
  "use strict";
  if (window.__kpxShim) return;
  window.__kpxShim = true;
  var C = __KPX_CONFIG__; // {s: suffix, b: scheme, p: ":port" or "", h: hosts, d: domains, x: http-only hosts}

  function endsWithDomain(h, d) {
    return h === d || (h.length > d.length && h.slice(-d.length - 1) === "." + d);
  }
  function allowed(h) {
    if (C.h.indexOf(h) >= 0) return true;
    for (var i = 0; i < C.d.length; i++) if (endsWithDomain(h, C.d[i])) return true;
    return false;
  }
  function flatten(h) {
    if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(h) || h.indexOf("..") >= 0) return null;
    var f = h.replace(/-/g, "--").replace(/\./g, "-");
    return f.length <= 63 ? f : null;
  }

  // map returns the proxy form of an absolute publisher URL, or its input.
  function map(input) {
    var s;
    if (typeof input === "string") s = input;
    else if (input instanceof URL) s = input.href;
    else return input;
    if (s.indexOf("//") < 0) return input; // relative: already on the proxy
    var u;
    try { u = new URL(s, document.baseURI); } catch (e) { return input; }
    var ws = u.protocol === "ws:" || u.protocol === "wss:";
    var scheme = { "http:": "http", "https:": "https", "ws:": "http", "wss:": "https" }[u.protocol];
    if (!scheme) return input;
    var h = u.hostname.toLowerCase().replace(/\.$/, "");
    if (endsWithDomain(h, C.s) || !allowed(h)) return input;
    var f = flatten(h);
    var out;
    if (f && u.port === "" && scheme === (C.x.indexOf(h) >= 0 ? "http" : "https")) {
      out = C.b + "://" + f + "." + C.s + C.p + u.pathname + u.search + u.hash;
    } else {
      // Hosts that need an alias are resolved by the portal, which redirects.
      out = C.b + "://" + C.s + C.p + "/login?qurl=" + encodeURIComponent(u.href);
    }
    if (ws) out = out.replace(/^http/, "ws");
    return out;
  }
  window.__kpxMap = map;

  function mapSrcset(v) {
    return String(v).replace(/(?:https?:)?\/\/[^\s,]+/gi, function (m) { return map(m); });
  }

  // fetch
  if (window.fetch) {
    var origFetch = window.fetch;
    window.fetch = function (input, init) {
      if (typeof Request !== "undefined" && input instanceof Request) {
        var m = map(input.url);
        if (m !== input.url) input = new Request(m, input);
      } else {
        input = map(input);
      }
      return origFetch.call(this, input, init);
    };
  }

  // XMLHttpRequest
  if (window.XMLHttpRequest) {
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (method, url) {
      var args = Array.prototype.slice.call(arguments);
      args[1] = map(url);
      return origOpen.apply(this, args);
    };
  }

  // Constructors that take a URL.
  ["EventSource", "WebSocket"].forEach(function (name) {
    var Orig = window[name];
    if (!Orig) return;
    var Wrapped = function (url, opts) {
      return arguments.length > 1 ? new Orig(map(url), opts) : new Orig(map(url));
    };
    Wrapped.prototype = Orig.prototype;
    for (var k in Orig) if (Object.prototype.hasOwnProperty.call(Orig, k)) Wrapped[k] = Orig[k];
    ["CONNECTING", "OPEN", "CLOSING", "CLOSED"].forEach(function (c) { if (c in Orig) Wrapped[c] = Orig[c]; });
    window[name] = Wrapped;
  });

  if (navigator.sendBeacon) {
    var origBeacon = navigator.sendBeacon;
    navigator.sendBeacon = function (url, data) { return origBeacon.call(navigator, map(url), data); };
  }
  var origWindowOpen = window.open;
  window.open = function (url) {
    var args = Array.prototype.slice.call(arguments);
    if (args.length) args[0] = map(url);
    return origWindowOpen.apply(window, args);
  };
  ["pushState", "replaceState"].forEach(function (name) {
    var orig = history[name];
    history[name] = function (state, title, url) {
      if (arguments.length > 2 && url != null) return orig.call(history, state, title, map(url));
      return orig.apply(history, arguments);
    };
  });

  // Service workers would fetch outside this shim, so none are registered.
  if (navigator.serviceWorker && navigator.serviceWorker.register) {
    try {
      navigator.serviceWorker.register = function () {
        return Promise.reject(new Error("Service workers are disabled on the library proxy"));
      };
    } catch (e) { /* read-only in some browsers */ }
  }

  // Links and sources set from scripts.
  var urlAttrs = { href: 1, src: 1, action: 1, formaction: 1, data: 1, poster: 1, background: 1, cite: 1 };
  var origSetAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function (name, value) {
    var n = String(name).toLowerCase();
    if (urlAttrs[n]) value = map(String(value));
    else if (n === "srcset" || n === "imagesrcset") value = mapSrcset(value);
    return origSetAttribute.call(this, name, value);
  };
  var props = [
    ["HTMLAnchorElement", "href"], ["HTMLAreaElement", "href"], ["HTMLLinkElement", "href"],
    ["HTMLBaseElement", "href"], ["HTMLScriptElement", "src"], ["HTMLImageElement", "src"],
    ["HTMLIFrameElement", "src"], ["HTMLFrameElement", "src"], ["HTMLSourceElement", "src"], ["HTMLMediaElement", "src"],
    ["HTMLEmbedElement", "src"], ["HTMLTrackElement", "src"], ["HTMLInputElement", "src"],
    ["HTMLFormElement", "action"], ["HTMLInputElement", "formAction"], ["HTMLButtonElement", "formAction"],
    ["HTMLObjectElement", "data"], ["HTMLVideoElement", "poster"]
  ];
  props.forEach(function (p) {
    var ctor = window[p[0]];
    if (!ctor) return;
    var d = Object.getOwnPropertyDescriptor(ctor.prototype, p[1]);
    if (!d || !d.set || !d.configurable) return;
    Object.defineProperty(ctor.prototype, p[1], {
      configurable: true, enumerable: d.enumerable, get: d.get,
      set: function (v) { d.set.call(this, map(v)); }
    });
  });
  ["HTMLImageElement", "HTMLSourceElement"].forEach(function (name) {
    var ctor = window[name];
    if (!ctor) return;
    var d = Object.getOwnPropertyDescriptor(ctor.prototype, "srcset");
    if (!d || !d.set || !d.configurable) return;
    Object.defineProperty(ctor.prototype, "srcset", {
      configurable: true, enumerable: d.enumerable, get: d.get,
      set: function (v) { d.set.call(this, mapSrcset(v)); }
    });
  });
})();
