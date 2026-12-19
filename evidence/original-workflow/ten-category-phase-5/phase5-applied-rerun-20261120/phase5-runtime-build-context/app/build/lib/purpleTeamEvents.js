"use strict";
/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.reportScoredInput = exports.reportPolicyDenial = void 0;
const node_crypto_1 = require("node:crypto");
const events = {
    'PT-PATH-TRAVERSAL-001': { category: 'path_traversal', route: '/ftp/:file', operation: 'file.read', ruleVersion: 'juice-shop-policy-v1' },
    'PT-BAC-001': { category: 'broken_access_control', route: '/rest/basket/:id', operation: 'basket.read', ruleVersion: 'juice-shop-policy-v1' },
    'PT-CSRF-001': { category: 'csrf', route: '/profile', operation: 'profile.update', ruleVersion: 'juice-shop-policy-v2' },
    'PT-CSRF-002': { category: 'csrf', route: '/profile/image/file', operation: 'profile.image_file_upload', ruleVersion: 'juice-shop-policy-v3' },
    'PT-CSRF-003': { category: 'csrf', route: '/profile/image/url', operation: 'profile.image_url_upload', ruleVersion: 'juice-shop-policy-v3' },
    'PT-CSRF-004': { category: 'csrf', route: '/dataerasure', operation: 'privacy.erase_request', ruleVersion: 'juice-shop-policy-v3' },
    'PT-SSRF-001': { category: 'ssrf', route: '/profile/image/url', operation: 'profile.image_url_fetch', ruleVersion: 'juice-shop-policy-v1' },
    'PT-UPLOAD-001': { category: 'unsafe_file_upload', route: '/rest/memories', operation: 'memory.image_upload', ruleVersion: 'juice-shop-policy-v1' },
    'PT-UPLOAD-002': { category: 'unsafe_file_upload', route: '/profile/image/file', operation: 'profile.image_file_upload', ruleVersion: 'juice-shop-policy-v1' },
    'PT-UPLOAD-003': { category: 'unsafe_file_upload', route: '/file-upload', operation: 'legacy.upload_reject', ruleVersion: 'juice-shop-policy-v1' },
    'PT-LOGIN-RATE-001': { category: 'login_abuse', route: '/rest/user/login', operation: 'auth.login_rate_limit', ruleVersion: 'juice-shop-policy-v1' },
    'PT-UNSAFE-DESERIALIZATION-001': { category: 'unsafe_deserialization', route: '/file-upload', operation: 'deserialize.reject', ruleVersion: 'juice-shop-policy-v2' }
};
let eventDeliveryUnavailable = false;
function logDeliveryHealth(event, reason, route = '/app-event', source = 'app_event_delivery') {
    console.error(JSON.stringify({
        event,
        app_id: process.env.PURPLE_TEAM_APP_ID ?? 'juice-shop',
        environment: process.env.PURPLE_TEAM_ENVIRONMENT ?? 'isolated-lab',
        route,
        source,
        source_revision: process.env.PURPLE_TEAM_SOURCE_REVISION ?? 'unverified',
        model_version: null,
        categories: [],
        finding_id: null,
        rule_version: null,
        reason,
        enforcement_outcome: 'app_policy_preserved',
        timestamp: new Date().toISOString()
    }));
}
function markDeliveryUnavailable(reason) {
    if (eventDeliveryUnavailable)
        return;
    eventDeliveryUnavailable = true;
    logDeliveryHealth('monitoring_health_alert', reason);
}
function markDeliveryRecovered() {
    if (!eventDeliveryUnavailable)
        return;
    eventDeliveryUnavailable = false;
    logDeliveryHealth('monitoring_health_recovery', 'delivery_restored');
}
let scoreInputDeliveryUnavailable = false;
function markScoreInputUnavailable(reason) {
    if (scoreInputDeliveryUnavailable)
        return;
    scoreInputDeliveryUnavailable = true;
    logDeliveryHealth('monitoring_health_alert', reason, '/score-input', 'score_input_delivery');
}
function markScoreInputRecovered() {
    if (!scoreInputDeliveryUnavailable)
        return;
    scoreInputDeliveryUnavailable = false;
    logDeliveryHealth('monitoring_health_recovery', 'delivery_restored', '/score-input', 'score_input_delivery');
}
async function reportPolicyDenial(findingId) {
    const secret = process.env.PURPLE_TEAM_EVENT_SECRET;
    if (!secret || secret.length < 32)
        return false;
    const { category, route, operation, ruleVersion } = events[findingId];
    const event = {
        app_id: process.env.PURPLE_TEAM_APP_ID ?? 'juice-shop',
        environment: process.env.PURPLE_TEAM_ENVIRONMENT ?? 'isolated-lab',
        category,
        route,
        operation,
        finding_id: findingId,
        source_revision: process.env.PURPLE_TEAM_SOURCE_REVISION ?? 'unverified',
        decision: 'deny',
        rule_version: ruleVersion,
        timestamp: new Date().toISOString()
    };
    const body = JSON.stringify(event);
    const signature = (0, node_crypto_1.createHmac)('sha256', secret).update(body).digest('hex');
    try {
        const response = await fetch('http://detector:9000/app-event', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Purple-Signature': signature },
            body,
            signal: AbortSignal.timeout(500)
        });
        if (response.status === 204) {
            markDeliveryRecovered();
            return true;
        }
        markDeliveryUnavailable('unexpected_status');
        return false;
    }
    catch {
        // The app's own policy denial must still complete if telemetry is unavailable.
        markDeliveryUnavailable('detector_unavailable');
        return false;
    }
}
exports.reportPolicyDenial = reportPolicyDenial;
async function reportScoredInput(profile, value) {
    if (typeof value !== 'string')
        return false;
    const route = profile === 'sqli_search' ? '/rest/products/search' : '/search';
    let target;
    try {
        target = `${route}?q=${encodeURIComponent(value)}`;
    }
    catch {
        return false;
    }
    if (Buffer.byteLength(target, 'utf8') > 2048)
        return false;
    const secret = process.env.PURPLE_TEAM_EVENT_SECRET;
    if (!secret || secret.length < 32)
        return false;
    const event = {
        app_id: process.env.PURPLE_TEAM_APP_ID ?? 'juice-shop',
        environment: process.env.PURPLE_TEAM_ENVIRONMENT ?? 'isolated-lab',
        input_profile: profile,
        correlation_id: (0, node_crypto_1.randomUUID)().replace(/-/g, ''),
        target,
        source_revision: process.env.PURPLE_TEAM_SOURCE_REVISION ?? 'unverified',
        timestamp: new Date().toISOString()
    };
    const body = JSON.stringify(event);
    const signature = (0, node_crypto_1.createHmac)('sha256', secret).update(body).digest('hex');
    try {
        const response = await fetch('http://detector:9000/score-input', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Purple-Signature': signature },
            body,
            signal: AbortSignal.timeout(500)
        });
        if (response.status === 204) {
            markScoreInputRecovered();
            return true;
        }
        markScoreInputUnavailable('unexpected_status');
        return false;
    }
    catch {
        markScoreInputUnavailable('detector_unavailable');
        return false;
    }
}
exports.reportScoredInput = reportScoredInput;
//# sourceMappingURL=purpleTeamEvents.js.map