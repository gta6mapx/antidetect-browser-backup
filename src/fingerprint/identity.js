/**
 * Persona identity layer (round 2, lane E) — our code, built on the
 * adapted fingerprint-suite utils (vendor/fingerprint-suite/utils.js,
 * Apache-2.0) which must be concatenated BEFORE this file in the same
 * scope. `__adApplyIdentity(cfg)` applies one persona config (built by
 * src/fingerprint/spoofer.py:build_config) to the current document.
 *
 * Design rules:
 *  - Prototype-level Proxy getters only (overrideInstancePrototype):
 *    descriptors stay on Navigator/Screen prototypes with their native
 *    enumerable/configurable flags, getters report native toString,
 *    and illegal-invocation semantics are preserved by the handler.
 *    The previous spoofer guarded every property with hasOwnProperty
 *    (always false for WebIDL attributes) so navigator/screen spoofing
 *    silently never ran — verified live on Chromium 153.
 *  - Installing twice in one document is a NO-OP (deep10 H1): the
 *    first application marks the document and later applications
 *    return immediately. Stacked proxies previously re-perturbed
 *    canvas/WebGL/audio on every reinjection, so the fingerprint
 *    depended on tab and timing. Injection also registers exactly
 *    once per page (injection.py); this guard is the second wall.
 *  - Canvas noise is seeded and stable: the perturbation is a pure
 *    function of (canvas seed, absolute pixel index), applied to a
 *    copy — the page's canvas is never mutated, repeated reads and
 *    identical canvases produce identical output.
 */
function __adApplyIdentity(cfg) {
    'use strict';

    // Idempotence guard (H1/F23): one application per identity per
    // document. Non-registry Symbol (Symbol.for was enumerable by
    // any page); a DIFFERENT identity hash re-applies (F20 stale
    // identity after persona edit) instead of no-oping forever.
    const identityHash = (() => {
        const text = cfg.userAgent + '|' + cfg.webglRenderer + '|'
            + cfg.languages.join(',') + '|' + cfg.canvasSeedInt;
        let h = 2166136261;
        for (let i = 0; i < text.length; i++) {
            h ^= text.charCodeAt(i);
            h = Math.imul(h, 16777619);
        }
        return (h >>> 0).toString(16);
    })();
    try {
        for (const sym of Object.getOwnPropertySymbols(window)) {
            if (String(sym.description || '')
                    .startsWith('ad.identity')
                    && window[sym] === identityHash) return;
        }
        Object.defineProperty(window, Symbol('ad.identity'),
                              {value: identityHash});
    } catch (e) { /* guard unavailable; injection dedupe stands */ }

    // Proxy cycle trap (F13 CreepJS recursion lie):
    // Object.setPrototypeOf(fn, Object.create(fn)).toString() must
    // throw TypeError like native; a bare Proxy forwards the set
    // to the target and the cycle (through the proxy identity)
    // recurses instead. Own installer so the trap knows the proxy.
    try {
        overridePropertyWithProxy = function (obj, name, handler) {
            const original = obj[name];
            let proxy;
            const wrapped = Object.assign({}, handler, {
                setPrototypeOf(target, newProto) {
                    let node = newProto;
                    const seen = new Set();
                    while (node) {
                        if (node === target || node === proxy
                                || seen.has(node)) {
                            throw new TypeError(
                                'Cyclic __proto__ value');
                        }
                        seen.add(node);
                        node = Object.getPrototypeOf(node);
                    }
                    return Reflect.setPrototypeOf(target, newProto);
                },
            });
            proxy = new Proxy(original,
                              stripProxyFromErrors(wrapped));
            redefineProperty(obj, name, {value: proxy});
            redirectToString(proxy, original);
        };
    } catch (e) { /* vendor installer stands */ }

    // ---- navigator -------------------------------------------------
    const nav = {
        userAgent: cfg.userAgent,
        appVersion: cfg.appVersion,
        appCodeName: 'Mozilla',
        appName: 'Netscape',
        product: 'Gecko',
        productSub: '20030107',
        vendor: cfg.vendor,
        platform: cfg.platform,
        language: cfg.language,
        languages: Object.freeze(cfg.languages.slice()),
        hardwareConcurrency: cfg.hardwareConcurrency,
        maxTouchPoints: 0, // desktop-only product: never a touchscreen
    };
    // deviceMemory exists only on Chromium; defining it where the
    // engine lacks it would itself be a tell.
    if ('deviceMemory' in navigator && cfg.deviceMemory) {
        nav.deviceMemory = cfg.deviceMemory;
    }
    // doNotTrack: real default is null (no header). Only override when
    // the persona opts in, matching the DNT header we then send.
    // oscpu is Firefox-only; Chromium must NOT gain it.
    if (cfg.doNotTrack) {
        nav.doNotTrack = '1';
    }
    overrideInstancePrototype(navigator, nav);

    // ---- screen + devicePixelRatio --------------------------------
    overrideInstancePrototype(screen, {
        width: cfg.screenWidth,
        height: cfg.screenHeight,
        availWidth: cfg.availWidth,
        availHeight: cfg.availHeight,
        availTop: cfg.availTop,
        availLeft: cfg.availLeft,
        colorDepth: cfg.colorDepth,
        pixelDepth: cfg.pixelDepth,
    });
    try {
        // Window dimension getters are OWN properties of window
        // (verified live), not Window.prototype: prototype override
        // silently no-ops. Wrap the own getters directly.
        // outer==inner is a headless tell (M8); outer is the persona
        // window (inner + browser chrome, capped at avail).
        // innerWidth/Height stay native: layout truth.
        const windowValues = {
            devicePixelRatio: cfg.devicePixelRatio,
            outerWidth: cfg.outerWidth,
            outerHeight: cfg.outerHeight,
            screenX: 0,
            screenY: 0,
            screenLeft: 0,
            screenTop: 0,
        };
        for (const [key, value] of Object.entries(windowValues)) {
            try {
                overrideGetterWithProxy(
                    window, key, makeHandler().getterValue(value));
            } catch (e) { /* leave native */ }
        }
    } catch (e) { /* descriptor layout differs; leave real */ }

    // ---- Client Hints (navigator.userAgentData) --------------------
    if (cfg.userAgentData) {
        // Vanilla brands array + entries are frozen (M8).
        try {
            cfg.userAgentData.brands.forEach((b) => Object.freeze(b));
            Object.freeze(cfg.userAgentData.brands);
            cfg.userAgentData.fullVersionList.forEach(
                (b) => Object.freeze(b));
            Object.freeze(cfg.userAgentData.fullVersionList);
        } catch (e) {}
        overrideUserAgentData(cfg.userAgentData);
        // getHighEntropyValues must not invent undefined keys for
        // unknown hints (M10); strip them from the vendor result.
        try {
            const uproto = Object.getPrototypeOf(
                navigator.userAgentData);
            overridePropertyWithProxy(uproto, 'getHighEntropyValues', {
                apply(target, ctx, args) {
                    const result = cache.Reflect.apply(
                        target, ctx, args);
                    return Promise.resolve(result).then((data) => {
                        const out = {};
                        for (const k of Object.keys(data || {})) {
                            if (data[k] !== undefined) out[k] = data[k];
                        }
                        return out;
                    });
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        } catch (e) { /* leave vendor GHEV */ }
    }

    // ---- WebGL unmasked vendor/renderer ----------------------------
    if (cfg.webglRenderer) {
        overrideWebGl({
            vendor: cfg.webglVendor,
            renderer: cfg.webglRenderer,
        });
        // Capability caps coherent with a discrete/modern-iGPU
        // persona (M8: SwiftShader MAX_TEXTURE_SIZE 8192 under an
        // RTX persona). Only caps with a near-universal desktop
        // value are pinned; extension lists stay native (a
        // fabricated list whose getExtension returns null is a
        // worse tell).
        try {
            const caps = new Map([
                [0x0D33, 16384],  // MAX_TEXTURE_SIZE
                [0x851C, 16384],  // MAX_CUBE_MAP_TEXTURE_SIZE
                [0x84E8, 16384],  // MAX_RENDERBUFFER_SIZE
                [0x0D3A, null],   // MAX_VIEWPORT_DIMS (typed array)
            ]);
            for (const proto of [window.WebGLRenderingContext
                    && WebGLRenderingContext.prototype,
                window.WebGL2RenderingContext
                    && WebGL2RenderingContext.prototype]) {
                if (!proto || !proto.getParameter) continue;
                overridePropertyWithProxy(proto, 'getParameter', {
                    apply(target, ctx, args) {
                        if (!(ctx instanceof WebGLRenderingContext)
                                && !(window.WebGL2RenderingContext
                                    && ctx instanceof
                                        WebGL2RenderingContext)) {
                            throw new TypeError(
                                'Illegal invocation');
                        }
                        const param = args && args[0];
                        if (caps.has(param)) {
                            const native = cache.Reflect.apply(
                                target, ctx, args);
                            if (param === 0x0D3A) {
                                return new Int32Array([16384, 16384]);
                            }
                            return Math.max(native || 0,
                                            caps.get(param));
                        }
                        return cache.Reflect.apply(target, ctx, args);
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
            }
        } catch (e) { /* leave native caps */ }
    }

    // ---- media codecs: canPlayType + isTypeSupported +
    //      mediaCapabilities must agree with each other --------------
    overrideCodecs(cfg.audioCodecs, cfg.videoCodecs);
    const codecMimes = new Set(cfg.codecMimes);
    const mimeOf = (type) => String(type || '').split(';')[0].trim().toLowerCase();
    // Codec-aware answers (M8): a known MIME with an unknown codec
    // (codecs="zzzz", hvc1 on a build without HEVC) must NOT answer
    // probably/true just because the container is known.
    const KNOWN_CODECS = ['avc1', 'avc3', 'mp4a', 'vp09', 'vp9',
        'vp08', 'vp8', 'av01', 'opus', 'vorbis', 'flac', 'mp3',
        'aac', 'theora', 'pcm', 'ulaw', 'alaw'];
    const codecSupported = (type) => {
        if (!codecMimes.has(mimeOf(type))) return null; // native
        const m = String(type || '').match(/codecs\s*=\s*"?([^";]+)"?/i);
        if (!m) return true;
        return m[1].split(',').every((c) => {
            const base = c.trim().toLowerCase().split('.')[0];
            return KNOWN_CODECS.includes(base);
        });
    };
    try {
        overridePropertyWithProxy(
            HTMLMediaElement.prototype, 'canPlayType', {
                apply(target, ctx, args) {
                    const supported = codecSupported(args && args[0]);
                    if (supported === false) return '';
                    return cache.Reflect.apply(target, ctx, args);
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
    } catch (e) { /* leave vendor canPlayType */ }
    try {
        if (window.MediaSource && MediaSource.isTypeSupported) {
            overridePropertyWithProxy(MediaSource, 'isTypeSupported', {
                apply(target, ctx, args) {
                    const supported = codecSupported(args && args[0]);
                    if (supported !== null) return supported;
                    return cache.Reflect.apply(target, ctx, args);
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        }
    } catch (e) { /* leave native */ }
    try {
        const mc = navigator.mediaCapabilities;
        if (mc && mc.decodingInfo) {
            overridePropertyWithProxy(
                Object.getPrototypeOf(mc), 'decodingInfo', {
                    apply(target, ctx, args) {
                        const result = cache.Reflect.apply(target, ctx, args);
                        const type = args && args[0] && args[0].type;
                        const contentType = args && args[0]
                            && (args[0].video && args[0].video.contentType
                                || args[0].audio && args[0].audio.contentType);
                        if (type && codecSupported(contentType) === true) {
                            return Promise.resolve(result).then((info) => ({
                                ...info,
                                supported: true,
                                smooth: true,
                                powerEfficient: true,
                            }));
                        }
                        return result;
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native */ }

    // ---- battery: proper BatteryManager-like singleton -------------
    // fingerprint-suite returns a plain object (no prototype, no event
    // surface, JSON null dischargingTime) — detectable. Ours is an
    // EventTarget with BatteryManager.prototype, native-shaped
    // getters, on* handler slots, and the SAME object on every call,
    // like the real API. Only override where getBattery exists
    // (secure contexts); defining it on insecure origins is a tell.
    try {
        if (typeof navigator.getBattery === 'function'
                && cfg.battery) {
            const batt = cfg.battery;
            const manager = new EventTarget();
            if (window.BatteryManager && BatteryManager.prototype) {
                Object.setPrototypeOf(manager, BatteryManager.prototype);
            }
            const handlers = {
                onchargingchange: null,
                onchargingtimechange: null,
                ondischargingtimechange: null,
                onlevelchange: null,
            };
            const startedAt = Date.now();
            const elapsedS = () => (Date.now() - startedAt) / 1000;
            const props = {
                charging: () => batt.charging,
                chargingTime: () => batt.chargingTime === null
                    ? Infinity
                    : Math.max(0, batt.chargingTime - elapsedS()),
                dischargingTime: () => batt.dischargingTime === null
                    ? Infinity
                    : Math.max(0, batt.dischargingTime - elapsedS()),
                // Level drifts plausibly instead of frozen (F23):
                // ~1%/10min discharging, faster charging, clamped.
                level: () => {
                    const delta = elapsedS() / 60000
                        * (batt.charging ? 1 : -0.1);
                    return Math.max(0, Math.min(1,
                        batt.level + delta));
                },
            };
            for (const [key, getter] of Object.entries(props)) {
                Object.defineProperty(manager, key, {
                    get: getter,
                    enumerable: false,
                    configurable: true,
                });
            }
            for (const key of Object.keys(handlers)) {
                Object.defineProperty(manager, key, {
                    get() { return handlers[key]; },
                    set(fn) { handlers[key] = fn; },
                    enumerable: false,
                    configurable: true,
                });
            }
            overridePropertyWithProxy(
                Object.getPrototypeOf(navigator), 'getBattery', {
                    apply(target, ctx) {
                        if (ctx !== navigator) {
                            throw new TypeError(
                                'Illegal invocation');
                        }
                        return Promise.resolve(manager);
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native battery */ }

    // ---- Intl default locale + timezone (F16) -------------------
    // Pin ONLY omitted locale/timezone. Explicit
    // Intl.DateTimeFormat('fr-FR', {timeZone: 'UTC'}) keeps fr-FR/UTC
    // in resolvedOptions AND formatting (vendor overrideIntlAPI
    // overwrote explicit values; detectable + functional break).
    try {
        const intlFlags = new WeakMap();
        const intlNames = ['DateTimeFormat', 'NumberFormat',
            'Collator', 'PluralRules', 'RelativeTimeFormat',
            'ListFormat', 'DisplayNames', 'Segmenter'];
        for (const name of intlNames) {
            const Orig = Intl[name];
            if (!Orig) continue;
            const Wrapped = function (locales, options) {
                const defaultedLocale = locales === undefined
                    || locales === null;
                if (defaultedLocale && cfg.displayLocale) {
                    locales = cfg.displayLocale;
                }
                const inst = new Orig(locales, options);
                intlFlags.set(inst, {
                    locale: defaultedLocale,
                    tz: !(options && options.timeZone),
                });
                return inst;
            };
            Wrapped.prototype = Orig.prototype;
            if (Orig.supportedLocalesOf) {
                Wrapped.supportedLocalesOf =
                    Orig.supportedLocalesOf.bind(Orig);
            }
            try {
                redirectToString(Wrapped, Orig.toString);
            } catch (e) { /* readable toString */ }
            Object.defineProperty(Intl, name, {
                value: Wrapped, writable: true, configurable: true});
        }
        for (const name of ['DateTimeFormat', 'NumberFormat']) {
            overridePropertyWithProxy(
                Intl[name].prototype, 'resolvedOptions', {
                    apply(target, ctx, args) {
                        const options = cache.Reflect.apply(
                            target, ctx, args);
                        const flags = intlFlags.get(ctx);
                        if (flags && flags.locale
                                && cfg.displayLocale) {
                            options.locale = cfg.displayLocale;
                        }
                        if (flags && flags.tz && cfg.timezone
                                && name === 'DateTimeFormat') {
                            options.timeZone = cfg.timezone;
                        }
                        return options;
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native Intl */ }

    // ---- canvas: seeded, stable, non-mutating noise ----------------
    // noise_canvas toggle is real (E4): explicit false leaves the
    // native canvas untouched; unset defaults on (the presented
    // identity before the toggle was wired).
    if (cfg.noiseCanvas) try {
        const seed = cfg.canvasSeedInt >>> 0;
        // Pure function of (seed, absolute pixel index): ~0.3% of
        // pixels get a +/-1 delta on one channel. Identical canvases
        // and repeated reads are bit-identical; different profiles
        // (different seeds) perturb different pixels.
        const perturb = (imageData, originX, originY, fullWidth) => {
            const data = imageData.data;
            const width = imageData.width;
            for (let y = 0; y < imageData.height; y++) {
                for (let x = 0; x < width; x++) {
                    const p = (originY + y) * fullWidth + (originX + x);
                    const h = (Math.imul(p + 1, 2654435761) ^ seed) >>> 0;
                    if (h % 997 >= 3) continue;
                    const i = (y * width + x) * 4 + ((h >>> 8) % 3);
                    // Parity scheme (F18): set channel LSB to the
                    // hash bit. Round-trip get->put->get is stable
                    // (second pass sees parity already set).
                    const want = (h >>> 16) & 1;
                    if ((data[i] & 1) !== want) {
                        data[i] += data[i] < 255 ? 1 : -1;
                    }
                }
            }
            return imageData;
        };
        const origGetImageData =
            CanvasRenderingContext2D.prototype.getImageData;
        overridePropertyWithProxy(
            CanvasRenderingContext2D.prototype, 'getImageData', {
                apply(target, ctx, args) {
                    if (!(ctx instanceof CanvasRenderingContext2D)) {
                        throw new TypeError('Illegal invocation');
                    }
                    const imageData =
                        cache.Reflect.apply(target, ctx, args);
                    try {
                        const canvas = ctx.canvas;
                        const sx = Math.max(0, Math.floor(args[0] || 0));
                        const sy = Math.max(0, Math.floor(args[1] || 0));
                        return perturb(imageData, sx, sy,
                                       canvas ? canvas.width
                                              : imageData.width);
                    } catch (e) {
                        return imageData;
                    }
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        // toDataURL/toBlob: perturb a COPY (via the wrapped
        // getImageData above), never the page's canvas. The captured
        // originals are called directly on the copy.
        const noisedCopy = (canvas) => {
            const copy = document.createElement('canvas');
            copy.width = canvas.width;
            copy.height = canvas.height;
            const ctx = copy.getContext('2d');
            ctx.drawImage(canvas, 0, 0);
            const imageData = ctx.getImageData(0, 0, copy.width,
                                               copy.height);
            ctx.putImageData(imageData, 0, 0);
            return copy;
        };
        const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        overridePropertyWithProxy(
            HTMLCanvasElement.prototype, 'toDataURL', {
                apply(target, ctx, args) {
                    if (!(ctx instanceof HTMLCanvasElement)) {
                        throw new TypeError('Illegal invocation');
                    }
                    try {
                        if (ctx.width > 0 && ctx.height > 0) {
                            return cache.Reflect.apply(
                                origToDataURL, noisedCopy(ctx), args);
                        }
                    } catch (e) { /* fall through to native */ }
                    return cache.Reflect.apply(target, ctx, args);
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        const origToBlob = HTMLCanvasElement.prototype.toBlob;
        if (origToBlob) {
            overridePropertyWithProxy(
                HTMLCanvasElement.prototype, 'toBlob', {
                    apply(target, ctx, args) {
                        if (!(ctx instanceof HTMLCanvasElement)) {
                            throw new TypeError('Illegal invocation');
                        }
                        try {
                            if (ctx.width > 0 && ctx.height > 0) {
                                return cache.Reflect.apply(
                                    origToBlob, noisedCopy(ctx), args);
                            }
                        } catch (e) { /* fall through to native */ }
                        return cache.Reflect.apply(target, ctx, args);
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
        // OffscreenCanvas (M8): same seeded noise, or the seed is
        // bypassed entirely via worker/main OffscreenCanvas reads.
        try {
            const OC2D = window.OffscreenCanvasRenderingContext2D;
            if (OC2D && OC2D.prototype.getImageData) {
                overridePropertyWithProxy(OC2D.prototype,
                    'getImageData', {
                        apply(target, ctx, args) {
                            const imageData = cache.Reflect.apply(
                                target, ctx, args);
                            try {
                                const canvas = ctx.canvas;
                                const sx = Math.max(0,
                                    Math.floor(args[0] || 0));
                                const sy = Math.max(0,
                                    Math.floor(args[1] || 0));
                                return perturb(imageData, sx, sy,
                                    canvas ? canvas.width
                                           : imageData.width);
                            } catch (e) { return imageData; }
                        },
                        get(target, prop, receiver) {
                            useStrictModeExceptions(prop);
                            return Reflect.get(target, prop, receiver);
                        },
                    });
            }
            if (window.OffscreenCanvas
                    && OffscreenCanvas.prototype.convertToBlob) {
                const origConvert =
                    OffscreenCanvas.prototype.convertToBlob;
                overridePropertyWithProxy(
                    OffscreenCanvas.prototype, 'convertToBlob', {
                        apply(target, ctx, args) {
                            try {
                                if (ctx.width > 0 && ctx.height > 0) {
                                    const copy = new OffscreenCanvas(
                                        ctx.width, ctx.height);
                                    const cctx = copy.getContext('2d');
                                    cctx.drawImage(ctx, 0, 0);
                                    const imageData = cctx.getImageData(
                                        0, 0, copy.width, copy.height);
                                    cctx.putImageData(imageData, 0, 0);
                                    return cache.Reflect.apply(
                                        origConvert, copy, args);
                                }
                            } catch (e) { /* native below */ }
                            return cache.Reflect.apply(
                                target, ctx, args);
                        },
                        get(target, prop, receiver) {
                            useStrictModeExceptions(prop);
                            return Reflect.get(target, prop, receiver);
                        },
                    });
            }
        } catch (e) { /* leave native OffscreenCanvas */ }
    } catch (e) { /* leave native canvas */ }

    // ---- fonts: FontFaceSet.check presents the persona list (A4) --
    // The check() surface is what font fingerprinters probe first;
    // it now answers from the persona font list instead of the host
    // font set. Glyph rendering/canvas width measurement still uses
    // host fonts — cross-OS personas belong on Camoufox (pin fonts);
    // the dashboard labels this honestly.
    try {
        if (cfg.fonts && cfg.fonts.length && document.fonts
                && document.fonts.check) {
            const personaFonts = new Set(
                cfg.fonts.map((f) => String(f).toLowerCase()));
            const generic = new Set(['serif', 'sans-serif', 'monospace',
                'cursive', 'fantasy', 'system-ui', 'ui-serif',
                'ui-sans-serif', 'ui-monospace', 'ui-rounded', 'math',
                'emoji', 'fangsong']);
            const familyOf = (font) => {
                // FIRST family in the list decides (M8:
                // '12px Calibri, sans-serif' answered via the
                // generic fallback, contradicting measureText).
                const head = String(font || '').split(',')[0].trim();
                const quoted = head.match(/"([^"]+)"|'([^']+)'/);
                if (quoted) {
                    return (quoted[1] || quoted[2]).trim().toLowerCase();
                }
                // Drop style/size tokens: 'italic bold 12px/1.5
                // Calibri' -> 'Calibri'.
                const words = head.split(/\s+/).filter((w) =>
                    !/^(italic|oblique|normal|bold|bolder|lighter|small-caps|\d+(\.\d+)?(px|pt|em|rem|%)(\/\S+)?|\d{3})$/i
                        .test(w));
                return words.join(' ').trim().toLowerCase();
            };
            overridePropertyWithProxy(
                Object.getPrototypeOf(document.fonts), 'check', {
                    apply(target, ctx, args) {
                        const family = familyOf(args && args[0]);
                        if (family && !generic.has(family)) {
                            return personaFonts.has(family);
                        }
                        return cache.Reflect.apply(target, ctx, args);
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native font check */ }

    // ---- WebGL image noise (noise_webgl toggle, E4) ----------------
    // Seeded +/-1 perturbation of readPixels output, same stable
    // scheme as canvas. Only when the toggle is explicitly on
    // (unset = off, preserving the prior presented identity).
    if (cfg.noiseWebgl) try {
        const seed = cfg.canvasSeedInt >>> 0;
        const perturbPixels = (pixels) => {
            if (!pixels || !pixels.length) return;
            for (let i = 0; i < pixels.length; i += 4) {
                const p = i / 4;
                const h = (Math.imul(p + 1, 2654435761) ^ seed) >>> 0;
                if (h % 997 >= 3) continue;
                const j = i + ((h >>> 8) % 3);
                pixels[j] = Math.max(0, Math.min(255,
                    pixels[j] + ((h >>> 16) & 1 ? 1 : -1)));
            }
        };
        for (const proto of [window.WebGLRenderingContext
                && WebGLRenderingContext.prototype,
            window.WebGL2RenderingContext
                && WebGL2RenderingContext.prototype]) {
            if (!proto || !proto.readPixels) continue;
            overridePropertyWithProxy(proto, 'readPixels', {
                apply(target, ctx, args) {
                    const result = cache.Reflect.apply(target, ctx, args);
                    try { perturbPixels(args[6]); } catch (e) {}
                    return result;
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        }
    } catch (e) { /* leave native readPixels */ }

    // ---- audio noise (noise_audio toggle, E4) ----------------------
    // Seeded inaudible perturbation of rendered channel data
    // (OfflineAudioContext fingerprint surface). Applied once per
    // buffer; amplitude ~1e-7, below audibility.
    if (cfg.noiseAudio) try {
        const seed = cfg.canvasSeedInt >>> 0;
        const done = new WeakSet();
        const noiseBuffer = (buffer) => {
            if (done.has(buffer)) return;
            done.add(buffer);
            for (let ch = 0; ch < buffer.numberOfChannels; ch++) {
                // Raw access via prototype original captured below.
                const data = origGetChannelData.call(buffer, ch);
                for (let i = 0; i < data.length; i += 997) {
                    const h = (Math.imul(i + 1, 2654435761)
                        ^ seed) >>> 0;
                    data[i] += ((h & 1) ? 1 : -1) * 1e-7;
                }
            }
        };
        const origGetChannelData =
            AudioBuffer.prototype.getChannelData;
        const wrapAudio = (name) => {
            if (!AudioBuffer.prototype[name]) return;
            overridePropertyWithProxy(
                AudioBuffer.prototype, name, {
                    apply(target, ctx, args) {
                        if (!(ctx instanceof AudioBuffer)) {
                            throw new TypeError(
                                'Illegal invocation');
                        }
                        // Noise BEFORE any read path (F18:
                        // copyFromChannel before getChannelData
                        // returned clean samples to compare).
                        try { noiseBuffer(ctx); } catch (e) {}
                        return cache.Reflect.apply(target, ctx, args);
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        };
        wrapAudio('getChannelData');
        wrapAudio('copyFromChannel');
        // copyToChannel writes page data into the buffer; noise
        // after the write so later reads match getChannelData.
        if (AudioBuffer.prototype.copyToChannel) {
            overridePropertyWithProxy(
                AudioBuffer.prototype, 'copyToChannel', {
                    apply(target, ctx, args) {
                        if (!(ctx instanceof AudioBuffer)) {
                            throw new TypeError(
                                'Illegal invocation');
                        }
                        const result = cache.Reflect.apply(
                            target, ctx, args);
                        done.delete(ctx);
                        try { noiseBuffer(ctx); } catch (e) {}
                        return result;
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native audio */ }

    // ---- WebGPU (webgpu_mode, E4/A13) ------------------------------
    // based: adapter info follows the WebGL persona GPU (host
    // adapter info would contradict the spoofed renderer);
    // disabled: navigator.gpu absent; real: native untouched.
    try {
        if (cfg.webgpuMode === 'disabled' && 'gpu' in navigator) {
            overrideInstancePrototype(navigator, {gpu: undefined});
        } else if (cfg.webgpuMode === 'based' && navigator.gpu
                && cfg.webglRenderer) {
            const renderer = cfg.webglRenderer;
            const vendorMatch = renderer.match(/ANGLE \(([^,]+),/);
            const gpuVendor = vendorMatch
                ? vendorMatch[1].trim().toLowerCase() : '';
            const modelMatch = renderer.match(
                /ANGLE \([^,]+,\s*(?:ANGLE Metal Renderer:\s*)?([^,)]+)/);
            const info = {
                vendor: gpuVendor,
                architecture: '',
                device: '',
                description: modelMatch
                    ? modelMatch[1].trim() : renderer,
                subgroupMinSize: 32,
                subgroupMaxSize: 32,
                isFallbackAdapter: false,
            };
            const gpuProto = Object.getPrototypeOf(navigator.gpu);
            overridePropertyWithProxy(gpuProto, 'requestAdapter', {
                apply(target, ctx, args) {
                    const result = cache.Reflect.apply(target, ctx, args);
                    return Promise.resolve(result).then((adapter) => {
                        if (!adapter) {
                            // No host adapter: return null like the
                            // native API (M8: fabricating an adapter
                            // where vanilla has none is a tell).
                            return null;
                        }
                        try {
                            Object.defineProperty(adapter, 'info', {
                                get: () => info, configurable: true});
                        } catch (e) {}
                        return adapter;
                    });
                },
                get(target, prop, receiver) {
                    useStrictModeExceptions(prop);
                    return Reflect.get(target, prop, receiver);
                },
            });
        }
    } catch (e) { /* leave native WebGPU */ }

    // ---- WebRTC disabled means disabled (M6) ---------------------
    // Chromium has no switch that removes RTCPeerConnection; the
    // policy alone still allows TURN-over-TCP relay. When the
    // persona pill is 'disabled', remove the API surface like
    // Firefox media.peerconnection.enabled=false does.
    try {
        if (cfg.webrtcDisabled) {
            // Own data properties of window (F15): prototype
            // override silently no-opped, API stayed live.
            for (const name of ['RTCPeerConnection',
                                'webkitRTCPeerConnection',
                                'RTCSessionDescription',
                                'RTCIceCandidate', 'RTCDataChannel']) {
                if (!(name in window)) continue;
                const desc = Object.getOwnPropertyDescriptor(
                    window, name);
                try {
                    if (desc && 'value' in desc
                            && typeof redefineProperty === 'function') {
                        redefineProperty(window, name,
                                         {value: undefined});
                    } else {
                        Object.defineProperty(window, name, {
                            value: undefined, writable: true,
                            configurable: true, enumerable: false});
                    }
                } catch (e) { /* leave native */ }
            }
        }
    } catch (e) { /* leave native WebRTC */ }

    // ---- connection / storage / geolocation accuracy (M8) -------
    try {
        const conn = navigator.connection;
        if (conn && cfg.connection) {
            const values = {};
            for (const k of Object.keys(cfg.connection)) {
                if (k in conn) values[k] = cfg.connection[k];
            }
            overrideInstancePrototype(conn, values);
            // downlink/rtt jitter by minute bucket (F23 frozen
            // values); seeded so tabs agree within a minute.
            const proto = Object.getPrototypeOf(conn);
            const jitter = (base, spread) => {
                const bucket = Math.floor(Date.now() / 60000);
                const h = (Math.imul(bucket + 1, 2654435761)
                    ^ (cfg.canvasSeedInt >>> 0)) >>> 0;
                return base + ((h % (spread * 2 + 1)) - spread);
            };
            if ('downlink' in conn) {
                Object.defineProperty(proto, 'downlink', {
                    get() {
                        return Math.max(0.5, Math.round(
                            jitter(cfg.connection.downlink * 10, 5))
                            / 10);
                    },
                    enumerable: true, configurable: true});
            }
            if ('rtt' in conn) {
                Object.defineProperty(proto, 'rtt', {
                    get() {
                        return Math.max(0,
                            jitter(cfg.connection.rtt, 25));
                    },
                    enumerable: true, configurable: true});
            }
        }
    } catch (e) { /* leave native connection */ }
    try {
        if (navigator.storage && navigator.storage.estimate
                && cfg.storageQuota) {
            overridePropertyWithProxy(
                Object.getPrototypeOf(navigator.storage), 'estimate', {
                    apply(target, ctx, args) {
                        if (ctx !== navigator.storage) {
                            throw new TypeError(
                                'Illegal invocation');
                        }
                        const result = cache.Reflect.apply(
                            target, ctx, args);
                        return Promise.resolve(result).then((est) => ({
                            usage: (est && est.usage) || 0,
                            quota: cfg.storageQuota,
                        }));
                    },
                    get(target, prop, receiver) {
                        useStrictModeExceptions(prop);
                        return Reflect.get(target, prop, receiver);
                    },
                });
        }
    } catch (e) { /* leave native storage */ }
    try {
        // Playwright geolocation presents accuracy 0, which no real
        // fix reports. Present a plausible seeded accuracy when the
        // native value is 0/absent; a real fix keeps its own.
        const geo = navigator.geolocation;
        if (geo && geo.getCurrentPosition) {
            const accuracy = 12 + (cfg.canvasSeedInt % 38);
            const fixPosition = (pos) => {
                try {
                    if (pos && pos.coords
                            && !(pos.coords.accuracy > 0)) {
                        Object.defineProperty(pos.coords, 'accuracy',
                            {value: accuracy, configurable: true});
                    }
                } catch (e) { /* coords immutable; leave */ }
                return pos;
            };
            for (const method of ['getCurrentPosition',
                                  'watchPosition']) {
                overridePropertyWithProxy(
                    Object.getPrototypeOf(geo), method, {
                        apply(target, ctx, args) {
                            const wrapped = Array.from(args || []);
                            if (typeof wrapped[0] === 'function') {
                                const success = wrapped[0];
                                wrapped[0] = (pos) =>
                                    success(fixPosition(pos));
                            }
                            return cache.Reflect.apply(
                                target, ctx, wrapped);
                        },
                        get(target, prop, receiver) {
                            useStrictModeExceptions(prop);
                            return Reflect.get(target, prop, receiver);
                        },
                    });
            }
        }
    } catch (e) { /* leave native geolocation */ }
    try {
        // Desktop persona: coarse-pointer / no-hover queries must
        // not contradict maxTouchPoints=0 on a touchscreen host
        // (L2). Only the matches flag is corrected on the native
        // MediaQueryList; listeners/media stay native.
        overridePropertyWithProxy(window, 'matchMedia', {
            apply(target, ctx, args) {
                const result = cache.Reflect.apply(target, ctx, args);
                try {
                    const q = String(args && args[0] || '')
                        .toLowerCase().replace(/\s+/g, '');
                    const resMatch = q.match(
                        /\((min-|max-)?resolution:([\d.]+)(dppx|dpi|dpcm)\)/);
                    if (resMatch) {
                        let want = parseFloat(resMatch[2]);
                        if (resMatch[3] === 'dpi') want /= 96;
                        if (resMatch[3] === 'dpcm') want /= 37.8;
                        const dpr = cfg.devicePixelRatio || 1;
                        const matches = resMatch[1] === 'min-'
                            ? dpr >= want
                            : resMatch[1] === 'max-'
                                ? dpr <= want
                                : Math.abs(dpr - want) < 0.01;
                        Object.defineProperty(result, 'matches',
                            {value: matches, configurable: true});
                    } else if (q.includes('(pointer:coarse)')
                            || q.includes('(any-pointer:coarse)')
                            || q.includes('(hover:none)')
                            || q.includes('(any-hover:none)')) {
                        Object.defineProperty(result, 'matches',
                            {value: false, configurable: true});
                    } else if (q.includes('(pointer:fine)')
                            || q.includes('(hover:hover)')) {
                        Object.defineProperty(result, 'matches',
                            {value: true, configurable: true});
                    }
                } catch (e) { /* leave native result */ }
                return result;
            },
            get(target, prop, receiver) {
                useStrictModeExceptions(prop);
                return Reflect.get(target, prop, receiver);
            },
        });
    } catch (e) { /* leave native matchMedia */ }

    // ---- plugins: brand-coherent list (F23) ----------------------
    // Microsoft Edge PDF Viewer under a Google Chrome UA (and vice
    // versa) is a brand tell. Present a filtered PluginArray-like
    // reusing the native Plugin objects.
    try {
        const isEdge = /Edg\//.test(cfg.userAgent);
        const nativePlugins = Array.from(navigator.plugins || []);
        const filtered = nativePlugins.filter((plugin) => {
            const name = plugin.name || '';
            if (/Microsoft Edge PDF/.test(name)) return isEdge;
            if (/Chrome PDF|Chromium PDF/.test(name)) return !isEdge;
            return true;
        });
        if (filtered.length !== nativePlugins.length) {
            const pluginArray = {};
            filtered.forEach((plugin, i) => {
                pluginArray[i] = plugin;
                if (plugin.name) pluginArray[plugin.name] = plugin;
            });
            Object.defineProperties(pluginArray, {
                length: {value: filtered.length},
                item: {value: (i) => filtered[i] || null},
                namedItem: {value: (name) =>
                    filtered.find((pl) => pl.name === name) || null},
                refresh: {value: () => {}},
                [Symbol.iterator]: {
                    value: function* () { yield* filtered; }},
            });
            if (window.PluginArray && PluginArray.prototype) {
                Object.setPrototypeOf(pluginArray,
                                      PluginArray.prototype);
            }
            overrideInstancePrototype(navigator,
                                      {plugins: pluginArray});
        }
    } catch (e) { /* leave native plugins */ }

    // ---- Web Workers (A2/H5): persona prelude ---------------------
    // Primary path is CDP Target auto-attach (injection.py): the
    // worker is paused before its script runs, the prelude is
    // evaluated in its realm, and native semantics are untouched
    // (real URL, shared state, importScripts, CSP, module imports)
    // -- including service workers, which cannot take a blob URL.
    // This constructor wrap is only the fallback for standalone
    // script use (cfg.workerPrelude set). Even here: SharedWorker
    // constructions are cached so shared state is not split, a CSP
    // that forbids blob: workers falls back to the original URL
    // (functional worker, host realm) instead of an async CSP
    // error, dynamic import()/import.meta.url are rebased, and the
    // prelude presents the original location + importScripts base.
    try {
        if (cfg.workerPrelude && window.Worker) {
            const prelude = cfg.workerPrelude;
            const sharedCache = new Map();
            let blobAllowed = null;
            const cspAllowsBlob = () => {
                if (blobAllowed !== null) return blobAllowed;
                blobAllowed = true;
                try {
                    let policy = '';
                    const meta = document.querySelector(
                        'meta[http-equiv="Content-Security-Policy" i]');
                    if (meta) policy = meta.content || '';
                    if (!policy && /^https?:$/.test(location.protocol)) {
                        const xhr = new XMLHttpRequest();
                        xhr.open('HEAD', location.href, false);
                        xhr.send();
                        policy = xhr.getResponseHeader(
                            'Content-Security-Policy') || '';
                    }
                    if (policy) {
                        const directives = {};
                        for (const part of policy.split(';')) {
                            const bits = part.trim().split(/\s+/);
                            if (bits[0]) {
                                directives[bits[0].toLowerCase()] =
                                    bits.slice(1);
                            }
                        }
                        const sources = directives['worker-src']
                            || directives['script-src']
                            || directives['default-src'];
                        if (sources && !sources.includes('blob:')
                                && !sources.includes('*')) {
                            blobAllowed = false;
                        }
                    }
                } catch (e) { /* assume allowed; construction decides */ }
                return blobAllowed;
            };
            const fetchSource = (url) => {
                const abs = new URL(url, location.href).href;
                if (abs.startsWith('data:')) {
                    const comma = abs.indexOf(',');
                    const meta = abs.slice(5, comma);
                    const body = abs.slice(comma + 1);
                    return /;base64$/i.test(meta)
                        ? atob(body) : decodeURIComponent(body);
                }
                const xhr = new XMLHttpRequest();
                xhr.open('GET', abs, false);
                xhr.withCredentials = true;
                xhr.send();
                if (xhr.status >= 200 && xhr.status < 300
                        || xhr.status === 0) {
                    return xhr.responseText;
                }
                throw new Error('worker fetch ' + xhr.status);
            };
            const wrap = (Original, isShared) => function (url) {
                const options = arguments[1];
                const abs = (() => {
                    try {
                        return new URL(url, location.href).href;
                    } catch (e) { return String(url); }
                })();
                const cacheKey = isShared
                    ? abs + '|' + (options && options.name || '')
                        + '|' + (options && options.type || '')
                    : null;
                if (cacheKey && sharedCache.has(cacheKey)) {
                    return sharedCache.get(cacheKey);
                }
                let worker;
                try {
                    if (!cspAllowsBlob()) {
                        throw new Error('CSP forbids blob workers');
                    }
                    let source = fetchSource(abs);
                    const isModule = options
                        && options.type === 'module';
                    if (isModule) {
                        source = source
                            .replace(
                                /(from\s*|import\s*)(['"])(\.{1,2}\/[^'"]+)\2/g,
                                (m, pre, q, spec) => pre + q
                                    + new URL(spec, abs).href + q)
                            .replace(
                                /(import\s*\(\s*)(['"])(\.{1,2}\/[^'"]+)\2/g,
                                (m, pre, q, spec) => pre + q
                                    + new URL(spec, abs).href + q)
                            .replace(/import\.meta\.url/g,
                                     JSON.stringify(abs));
                    }
                    const blob = new Blob(
                        [prelude.split('__AD_WORKER_URL__')
                            .join(abs.replace(/"/g, '%22')),
                         '\n;', source],
                        {type: 'text/javascript'});
                    worker = new Original(
                        URL.createObjectURL(blob), options);
                } catch (e) {
                    worker = new Original(url, options);
                }
                if (cacheKey) sharedCache.set(cacheKey, worker);
                return worker;
            };
            // Worker/SharedWorker are interface objects: own data
            // properties of window, NOT getters on Window.prototype,
            // so overrideInstancePrototype silently no-ops on them
            // (verified live). Redefine the own property, preserving
            // its native descriptor flags.
            const installWrapped = (name) => {
                const isShared = name === 'SharedWorker';
                const Native = window[name];
                if (!Native || Native.__adWrapped) return;
                const Wrapped = wrap(Native, isShared);
                Object.defineProperties(Wrapped, {
                    name: {value: name},
                    prototype: {value: Native.prototype},
                    __adWrapped: {value: true},
                });
                try {
                    redirectToString(Wrapped, Native.toString);
                } catch (e) { /* toString stays readable */ }
                const desc = Object.getOwnPropertyDescriptor(
                    window, name);
                if (desc && 'value' in desc) {
                    redefineProperty(window, name, {value: Wrapped});
                } else {
                    Object.defineProperty(window, name, {
                        value: Wrapped, writable: true,
                        configurable: true, enumerable: false});
                }
            };
            installWrapped('Worker');
            installWrapped('SharedWorker');
        }
    } catch (e) { /* leave native Worker */ }
}
