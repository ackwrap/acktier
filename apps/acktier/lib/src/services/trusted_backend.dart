import 'dart:convert';

import 'package:flutter/services.dart';

import 'center.dart';
import 'local_node.dart';
import 'node_backend.dart';

class TrustedSignerSnapshot {
  const TrustedSignerSnapshot({
    required this.version,
    this.networkId,
    this.publicKey,
    this.centerUrl,
    this.expiresAt,
    this.trustJson,
    this.policy,
  });

  factory TrustedSignerSnapshot.fromJson(Json map) => TrustedSignerSnapshot(
    version: (map['version'] as num?)?.toInt() ?? 0,
    networkId: map['networkId'] as String?,
    publicKey: map['publicKey'] as String?,
    centerUrl: map['centerUrl'] as String?,
    expiresAt: map['expiresAt'] is String
        ? DateTime.tryParse(map['expiresAt'] as String)?.toLocal()
        : null,
    trustJson: map['trustJson'] as String?,
    policy: map['policy'] is Json ? map['policy'] as Json : null,
  );

  final int version;
  final String? networkId;
  final String? publicKey;
  final String? centerUrl;
  final DateTime? expiresAt;
  final String? trustJson;
  final Json? policy;
}

abstract interface class TrustedNodeDriver {
  Uri get center;
  String get directory;

  Future<void> pair(String code);
  Future<List<Json>> list(String name);
  Future<Json> createKey(String label, int hours, bool reusable);
  Future<void> revokeKey(String id);
  Future<void> rejectRequest(String nodeKey);
  Future<Json> prepareMember(Json draft, String nodeKey, String name);
  Future<String> apply(String source, {int? expectedVersion});
  Future<String> renew();
  Future<TrustedSignerSnapshot?> inspect();
}

abstract interface class TrustedNodeValidityDriver
    implements TrustedNodeDriver {
  @override
  Future<String> apply(
    String source, {
    int? expectedVersion,
    int? validForHours,
  });

  @override
  Future<String> renew({int? validForHours});
}

/// Bridge over `com.ackwrap.acktier/vpn` supporting both ordinary mobile VPN
/// operations and full mobile Trusted Node signing operations.
class MobileVpnBridge implements MobileNodeBackend, MobileVpnControl {
  const MobileVpnBridge([
    this.channel = const MethodChannel('com.ackwrap.acktier/vpn'),
  ]);

  final MethodChannel channel;

  @override
  Future<Json?> connect() => invokeStatus('connect');

  @override
  Future<Json?> disconnect() => invokeStatus('disconnect');

  @override
  Future<Json?> invokeStatus(String method, [Object? arguments]) async {
    try {
      final raw = await channel.invokeMethod<String>(method, arguments);
      return raw == null ? null : jsonDecode(raw) as Json;
    } on PlatformException catch (error) {
      throw AppFailure(error.code, error.message);
    }
  }

  @override
  Future<MobileNodeReply> rpc(
    String action, [
    Map<String, dynamic> payload = const {},
  ]) async {
    try {
      final raw = await channel.invokeMethod<String>('rpc', {
        'action': action,
        ...payload,
      });
      if (raw == null) return (status: null, data: null);
      final reply = jsonDecode(raw) as Json;
      final status = reply['status'] is Json ? reply['status'] as Json : null;
      return (status: status, data: reply['data']);
    } on PlatformException catch (error) {
      throw AppFailure(error.code, error.message);
    }
  }
}

class MobileTrustedNode implements TrustedNodeValidityDriver {
  const MobileTrustedNode({
    required this.bridge,
    required this.center,
    this.directory = 'mobile-trusted-node',
  });

  final MobileNodeBackend bridge;
  @override
  final Uri center;
  @override
  final String directory;

  Map<String, dynamic> _base([Map<String, dynamic> extra = const {}]) => {
    'trusted': {'serverUrl': center.toString(), ...extra},
  };

  @override
  Future<void> pair(String code) async {
    await bridge.rpc('trustedPair', _base({'code': code}));
  }

  Future<void> connectPaired() async {
    await bridge.rpc('trustedConnect', _base());
  }

  Future<Json?> joinLocal() async {
    final res = await bridge.rpc('trustedJoinLocal', _base());
    return res.status;
  }

  @override
  Future<List<Json>> list(String name) async {
    final action = switch (name) {
      'requests' => 'trustedRequests',
      'nodes' => 'trustedNodes',
      'key-list' => 'trustedKeyList',
      _ => throw ArgumentError.value(name, 'name'),
    };
    final res = await bridge.rpc(action, _base());
    return rows(res.data);
  }

  @override
  Future<Json> createKey(String label, int hours, bool reusable) async {
    final res = await bridge.rpc(
      'trustedKeyCreate',
      _base({'label': label, 'hours': hours, 'reusable': reusable}),
    );
    if (res.data is! Json) throw const AppFailure('invalid_response');
    return res.data as Json;
  }

  @override
  Future<void> revokeKey(String id) async {
    await bridge.rpc('trustedKeyRevoke', _base({'keyId': id}));
  }

  @override
  Future<void> rejectRequest(String nodeKey) async {
    await bridge.rpc('trustedRequestReject', _base({'nodeKey': nodeKey}));
  }

  @override
  Future<Json> prepareMember(Json draft, String nodeKey, String name) async {
    final res = await bridge.rpc(
      'trustedPrepareMember',
      _base({
        'memberInput': jsonEncode({
          'draft': draft,
          'nodeKey': nodeKey,
          'name': name,
        }),
      }),
    );
    if (res.data is! Json) throw const AppFailure('invalid_response');
    return res.data as Json;
  }

  @override
  Future<String> apply(
    String source, {
    int? expectedVersion,
    int? validForHours,
  }) async {
    final res = await bridge.rpc(
      'trustedApply',
      _base({
        'policy': source,
        if (expectedVersion != null && expectedVersion > 0)
          'expectedVersion': expectedVersion,
        'validForHours': ?validForHours,
      }),
    );
    final data = res.data;
    return data is Json ? '${data['message'] ?? ''}' : '';
  }

  @override
  Future<String> renew({int? validForHours}) async {
    final res = await bridge.rpc(
      'trustedRenew',
      _base({'validForHours': ?validForHours}),
    );
    final data = res.data;
    return data is Json ? '${data['message'] ?? ''}' : '';
  }

  @override
  Future<TrustedSignerSnapshot?> inspect() async {
    final status = await bridge.invokeStatus('status');
    final trusted = status?['trusted'];
    if (trusted is! Json) return null;
    return TrustedSignerSnapshot.fromJson(trusted);
  }
}

TrustedNodeIdentity trustedIdentityFromMobileJson(
  Json map, {
  Uri? fallbackCenter,
  Object? localEnrollmentFailure,
}) {
  final rawCenter = map['centerUrl'] as String? ?? fallbackCenter?.toString();
  return TrustedNodeIdentity(
    directory: '${map['directory'] ?? 'mobile-trusted-node'}',
    version: (map['version'] as num?)?.toInt() ?? 1,
    networkId: map['networkId'] as String?,
    publicKey: map['publicKey'] as String?,
    centerUrl: rawCenter != null && rawCenter.isNotEmpty ? rawCenter : null,
    localEnrollmentFailure: localEnrollmentFailure,
  );
}
