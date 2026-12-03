import 'dart:convert';

import 'center.dart';

class PolicyDraft {
  PolicyDraft(Json response)
    : data = response['draft'] as Json,
      analysis = response['analysis'] as Json;

  final Json data;
  final Json analysis;
  String get id => data['id'] as String;
  String get name => data['name'] as String;
  String get revision => data['updatedAt'] as String;
  Json get policy => data['policy'] as Json;
  bool get valid => analysis['valid'] == true;
  bool get stale => analysis['baseStale'] == true;
}

class ManagedNetwork {
  const ManagedNetwork(this.client);

  final CenterClient client;

  Future<PolicyDraft> loadDraft(String id) async =>
      PolicyDraft(await client.call('GET', '/drafts/$id') as Json);

  Future<PolicyDraft> createDraft(String name, {Json? policy}) async =>
      PolicyDraft(
        await client.call(
              'POST',
              '/drafts',
              body: {
                'name': name,
                'fromActive': policy == null,
                'policy': ?policy,
              },
            )
            as Json,
      );

  Future<PolicyDraft> saveDraft(PolicyDraft draft, Json policy) async =>
      PolicyDraft(
        await _draftCall(
              'PUT',
              draft,
              body: {
                'name': draft.name,
                'note': draft.data['note'] ?? '',
                'policy': policy,
              },
            )
            as Json,
      );

  Future<void> deleteDraft(PolicyDraft draft) async {
    await _draftCall('DELETE', draft);
  }

  Future<void> publishDraft(PolicyDraft draft) async {
    await _draftCall('POST', draft, suffix: '/publish');
  }

  Future<Json> previewAccess(
    PolicyDraft draft, {
    required String src,
    required String dst,
    required String proto,
    int? port,
  }) async =>
      await client.call(
            'POST',
            '/drafts/${draft.id}/preview-access',
            body: {
              'src': src,
              'dst': dst,
              'proto': proto,
              if (port != null && port > 0) 'port': port,
            },
          )
          as Json;

  Future<void> changePassword({
    required String currentPassword,
    required String newPassword,
  }) async {
    await client.call(
      'POST',
      '/password',
      body: {
        'currentPassword': currentPassword,
        'newPassword': newPassword,
      },
    );
  }

  Future<PolicyDraft> stageDevice(Json node, {required bool remove}) async {
    final key = node['nodeKey'] as String;
    final name = (node['hostname'] ?? node['name'] ?? 'Device') as String;
    final draft = await createDraft(String.fromCharCodes(name.runes.take(64)));
    return PolicyDraft(
      await _draftCall(
            remove ? 'DELETE' : 'POST',
            draft,
            suffix: remove
                ? '/members/${Uri.encodeComponent(key)}'
                : '/members',
            body: remove ? null : {'nodeKey': key, 'name': name},
          )
          as Json,
    );
  }

  Future<Object?> _draftCall(
    String method,
    PolicyDraft draft, {
    String suffix = '',
    Json? body,
  }) => client.call(
    method,
    '/drafts/${draft.id}$suffix',
    query: {'revision': draft.revision},
    body: body,
  );
}

Json? parsePolicy(String text) {
  try {
    final value = jsonDecode(text);
    return value is Json &&
            value['members'] is List &&
            value['acl'] is Json &&
            value['dns'] is Json
        ? value
        : null;
  } on FormatException {
    return null;
  }
}

Json deepCloneJson(Json source) => jsonDecode(jsonEncode(source)) as Json;
