@props(['conn', 'hideUnknown' => false])

@php
    // How the connection got through (issue #130). See AuditConnection::transport().
    // A punch tag is only the attempt the controller requested: this API has no
    // proof which attempt won, so it stays Unknown and the raw tag remains in
    // $conn->path. The generic hint says the outcome is unconfirmed.
    $transport = $conn->transport();
    $relay = $conn->relaySession;
    $relayConfirmed = $conn->relayConfirmed();
    // The generic unknown hint covers "not reported" and "only requested":
    // a punch tag never proves the attempt that won.
    $unknownHint = __('logs.path_unknown_hint');
    // Only a confirmed relay may read as "Relay". A requested one (hbbs tag
    // or an hbbr session still open, which can still lose) says "requested";
    // transport() still classifies it unknown for filters, CSV and overview.
    $relayBadge = $relayConfirmed && $relay
        ? [__('logs.path_relay'), 'bg-warning-subtle text-warning', 'ri-server-line',
            __('logs.path_relay_hint', ['size' => \Illuminate\Support\Number::fileSize($relay->bytes, maxPrecision: 1)])]
        : [__('logs.path_relay_requested'), 'bg-secondary-subtle text-secondary', 'ri-server-line',
            __('logs.path_relay_requested_hint')];
    $requestedRelay = $conn->path === 'relay' && ! $relayConfirmed;
    [$label, $class, $icon, $hint] = match ($transport) {
        'relay' => $relayBadge,
        // Kept for an authoritative direct outcome; the current client API has
        // none, so transport() never returns these two.
        'direct' => [__('logs.path_direct'), 'bg-success-subtle text-success', 'ri-arrow-left-right-line', __('logs.path_direct_hint')],
        'direct-webrtc' => [__('logs.path_direct_webrtc'), 'bg-success-subtle text-success', 'ri-arrow-left-right-line', __('logs.path_direct_webrtc_hint')],
        'lan' => [__('logs.path_lan'), 'bg-info-subtle text-info', 'ri-router-line', __('logs.path_lan_hint')],
        'unknown' => $requestedRelay
            ? $relayBadge
            : [__('logs.path_unknown'), 'bg-secondary-subtle text-secondary', 'ri-question-line', $unknownHint],
        default => [null, null, null, __('logs.path_unknown_hint')],
    };
@endphp

@if ($label && ! ($hideUnknown && $transport === 'unknown' && ! $requestedRelay))
    <span {{ $attributes->merge(['class' => "badge $class"]) }} title="{{ $hint }}"><i class="{{ $icon }} me-1"></i>{{ $label }}</span>
@elseif (! $hideUnknown)
    <span {{ $attributes->merge(['class' => 'text-muted']) }} title="{{ $hint }}">—</span>
@endif
