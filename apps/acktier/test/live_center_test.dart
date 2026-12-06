import 'dart:convert';
import 'dart:io';

import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/daemon_service.dart';
import 'package:acktier_app/src/services/desktop.dart';
import 'package:acktier_app/src/services/local_node.dart';
import 'package:acktier_app/src/services/managed.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final environment = Platform.environment;
  final bin = environment['ACKTIER_TEST_BIN'];
  final managedAdmin = environment['ACKTIER_TEST_MANAGED_ADMIN'];
  final managedNode = environment['ACKTIER_TEST_MANAGED_NODE'];
  final trustedAdmin = environment['ACKTIER_TEST_TRUSTED_ADMIN'];
  final nodeUrl = environment['ACKTIER_TEST_TRUSTED_NODE'];
  final password = environment['ACKTIER_TEST_PASSWORD'];
  final skip =
      [
        bin,
        managedAdmin,
        managedNode,
        trustedAdmin,
        nodeUrl,
        password,
      ].contains(null)
      ? 'Provide two disposable loopback centers and a Go binary (see README).'
      : false;
  DesktopDaemon daemon() => DesktopDaemon(
    '$bin${Platform.pathSeparator}acktierd${Platform.isWindows ? '.exe' : ''}',
  );

  test('center login, managed drafts, device removal and enrollment', () async {
    final admin = CenterClient(centerOrigin(managedAdmin!), language: 'en');
    addTearDown(admin.close);
    final directory = await Directory.systemTemp.createTemp(
      'acktier-flutter-test-',
    );
    addTearDown(() => directory.delete(recursive: true));
    final session = await admin.login(password!);
    expect(session.mode, SigningMode.unbound);
    await admin.call('POST', '/setup/managed', body: {'confirm': true});
    expect((await admin.session()).mode, SigningMode.managed);
    final api = ManagedNetwork(admin);
    final stateFile = File.fromUri(
      directory.uri.resolve('node/device.state.json'),
    );
    final stateArg = '--state=${stateFile.path}';
    final deviceDaemon = daemon();
    final created = await admin.call(
      'POST',
      '/keys',
      body: {'label': 'fixture', 'ttlHours': 2, 'reusable': false},
    ) as Json;
    expect(created['key'], isNotEmpty);
    final registration = {'serverUrl': managedNode, 'hostname': 'fixture'};
    const daemonOptions = [
      'daemon',
      '-require-joined',
      '-tun=memory',
      '-ipc=off',
      '-udp=',
      '-tcp=',
      '-hy2=',
      '-anytls=',
      '-upnp=false',
      '-lan-discovery=false',
    ];
    await expectLater(
      deviceDaemon.run([...daemonOptions, stateArg, '-api=']),
      throwsA(
        isA<AppFailure>().having(
          (e) => e.detail,
          'error',
          contains('join an AckTier center'),
        ),
      ),
    );
    expect(await stateFile.exists(), isFalse);
    await expectLater(
      deviceDaemon.run([
        'join',
        stateArg,
      ], input: jsonEncode({...registration, 'authKey': created['key']})),
      throwsA(
        isA<AppFailure>().having(
          (e) => e.detail,
          'error',
          contains('waiting for owner approval'),
        ),
      ),
    );
    final pending = await querySavedEnrollment(
      deviceDaemon.executable,
      stateFile.path,
    );
    expect(pending?.pending, isTrue);
    expect(pending?.ready, isFalse);
    expect(pending?.serverUrl, managedNode);
    final key = (await daemon().run(['node-key', stateArg])).trim();
    final draft = await api.stageDevice({
      'nodeKey': key,
      'hostname': 'fixture',
    }, remove: false);
    expect(draft.valid, isTrue);
    expect(rows(draft.policy['members']).single['nodeKey'], key);
    final saved = await api.saveDraft(draft, draft.policy);
    await expectLater(
      api.publishDraft(draft),
      throwsA(
        isA<AppFailure>().having(
          (error) => error.code,
          'code',
          'draft_changed',
        ),
      ),
    );
    await api.publishDraft(saved);
    await deviceDaemon.run(['join', stateArg], input: jsonEncode(registration));
    expect(
      (await querySavedEnrollment(
        deviceDaemon.executable,
        stateFile.path,
      ))?.ready,
      isTrue,
    );
    final profile = jsonDecode(await stateFile.readAsString()) as Json;
    final portProbe = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final address = '127.0.0.1:${portProbe.port}';
    await portProbe.close();
    final local = LocalNodeClient(
      baseUrl: 'http://$address',
      token: profile['localApiToken'] as String,
    );
    addTearDown(local.close);
    final running = await Process.start(
      deviceDaemon.executable,
      [...daemonOptions, stateArg, '-api=$address'],
      environment: {
        'APPDATA': directory.path,
        'XDG_CONFIG_HOME': directory.path,
        'HOME': directory.path,
      },
    );
    final output = running.stdout.drain<void>();
    final errors = utf8.decoder.bind(running.stderr).join();
    addTearDown(() async {
      running.kill();
      await Future.wait([running.exitCode, output, errors]);
    });
    Future<String> waitForDaemon({String? previous}) async {
      final elapsed = Stopwatch()..start();
      while (elapsed.elapsed < const Duration(seconds: 8)) {
        try {
          final instance = await local.daemonInstance();
          if (instance != null &&
              instance.id != previous &&
              hasCenterAuthorization(await local.status())) {
            return instance.id;
          }
        } on AppFailure catch (error) {
          if (error.code != 'daemon_unreachable') rethrow;
        }
        await Future<void>.delayed(const Duration(milliseconds: 80));
      }
      fail('Daemon did not reconnect with signed membership');
    }

    final first = await waitForDaemon();
    await local.restart();
    await waitForDaemon(previous: first);
    await local.shutdown();
    expect(await running.exitCode.timeout(const Duration(seconds: 5)), 0);

    final nodes = rows(await admin.call('GET', '/nodes'));
    expect(nodes.single['status'], 'member');
    final removed = await api.stageDevice(nodes.single, remove: true);
    await api.publishDraft(removed);
    final active = await admin.call('GET', '/policy/active') as Json;
    expect(rows((active['snapshot'] as Json)['members']), isEmpty);

    final id = (created['row'] as Json)['id'];
    await admin.call('POST', '/keys/$id/revoke');
    final keys = rows(await admin.call('GET', '/keys'));
    expect(keys.single['state'], 'revoked');
    expect(keys.single.containsKey('key'), isFalse);
    await admin.logout();
    expect((await admin.session()).authenticated, isFalse);
  }, skip: skip);

  test(
    'trusted pairing, observer permissions and enrollment without a trust file',
    () async {
      final admin = CenterClient(centerOrigin(trustedAdmin!), language: 'en');
      addTearDown(admin.close);
      final directory = await Directory.systemTemp.createTemp(
        'acktier-flutter-test-',
      );
      addTearDown(() => directory.delete(recursive: true));
      await admin.login(password!);
      final pairing = await admin.call('POST', '/setup/trusted-node') as Json;
      expect((await admin.session()).mode, SigningMode.waiting);
      final dir = directory.uri.resolve('trusted/').toFilePath();
      final node = TrustedNode(daemon(), centerOrigin(nodeUrl!), dir);
      Future<Json> signerStatus() async =>
          jsonDecode(await node.command('status')) as Json;
      final code = pairing['code'] as String;
      final invalidCode = code == '0' * 32 ? '1' * 32 : '0' * 32;
      await expectLater(node.pair(invalidCode), throwsA(isA<AppFailure>()));
      expect((await signerStatus())['paired'], isFalse);
      expect(inspectTrustedNodeDir(dir), isNull);
      expect((await admin.session()).mode, SigningMode.waiting);

      await node.pair(code);
      final confirmed = await signerStatus();
      expect(confirmed['paired'], isTrue);
      final pairedVersion = confirmed['version'] as int;
      expect((await admin.session()).mode, SigningMode.observer);
      await expectLater(
        admin.call('POST', '/keys', body: {'label': 'forbidden'}),
        throwsA(
          isA<AppFailure>().having(
            (error) => error.code,
            'code',
            'trusted_node_required',
          ),
        ),
      );
      expect(await node.list('requests'), isEmpty);
      expect(await node.list('nodes'), isEmpty);
      final created = await node.createKey('fixture', 2, false);
      expect(created['key'], isNotEmpty);

      final state = File.fromUri(directory.uri.resolve('device.state.json'));
      final stateArg = '--state=${state.path}';
      await expectLater(
        node.daemon.run(
          ['join', stateArg],
          input: jsonEncode({
            'serverUrl': nodeUrl,
            'hostname': 'fixture',
            'authKey': created['key'],
          }),
        ),
        throwsA(
          isA<AppFailure>().having(
            (error) => error.detail,
            'error',
            contains('waiting for owner approval'),
          ),
        ),
      );
      final pending = await querySavedEnrollment(
        node.daemon.executable,
        state.path,
      );
      expect(pending?.pending, isTrue);
      expect(pending?.ready, isFalse);

      final request = (await node.list('requests')).single;
      expect(request['hostname'], 'fixture');
      await node.revokeKey(created['id'] as String);
      expect((await node.list('key-list')).single['revoked'], isTrue);
      final policy = File.fromUri(directory.uri.resolve('trusted/policy.json'));
      final source = jsonDecode(await policy.readAsString()) as Json;
      final member = await node.prepareMember(
        source,
        request['nodeKey'] as String,
        'fixture',
      );
      expect(member['nodeKey'], request['nodeKey']);
      expect(member['routes'], isNull);
      expect(await node.list('requests'), hasLength(1));
      source['members'] = [member];
      expect(
        await node.apply(jsonEncode(source), expectedVersion: pairedVersion),
        contains('policy v${pairedVersion + 1}'),
      );
      expect(
        rows((jsonDecode(await policy.readAsString()) as Json)['members'])
            .single['nodeKey'],
        request['nodeKey'],
      );
      await expectLater(
        node.apply(jsonEncode(source), expectedVersion: pairedVersion),
        throwsA(
          isA<AppFailure>().having(
            (error) => error.detail,
            'detail',
            contains('active policy changed'),
          ),
        ),
      );
      final active = await admin.call('GET', '/policy/active') as Json;
      expect((active['snapshot'] as Json)['version'], pairedVersion + 1);

      await node.daemon.run([
        'join',
        stateArg,
      ], input: jsonEncode({'serverUrl': nodeUrl}));
      expect(
        (await querySavedEnrollment(node.daemon.executable, state.path))?.ready,
        isTrue,
      );

      final localState = directory.uri
          .resolve('signing-device.json')
          .toFilePath();
      Future<String> enrollSigningDevice() =>
          node.command('join-local', flags: ['--state=$localState']);
      expect(await enrollSigningDevice(), contains('enrollment verified'));
      expect(
        (await querySavedEnrollment(node.daemon.executable, localState))?.ready,
        isTrue,
      );
      final localKey = (await node.daemon.run([
        'node-key',
        '--state=$localState',
      ])).trim();
      final updated = await admin.call('GET', '/policy/active') as Json;
      final snapshot = updated['snapshot'] as Json;
      final original = active['snapshot'] as Json;
      expect(snapshot['version'], pairedVersion + 2);
      final members = rows(snapshot['members']);
      expect(members.map((member) => member['nodeKey']), [
        request['nodeKey'],
        localKey,
      ]);

      // Default ICMP rules are compiled from the new signed member list.
      final memberRules = <Json>[];
      for (final (field, prefixLength, protocol) in [
        ('ipv4', 32, 1),
        ('ipv6', 128, 58),
      ]) {
        final prefixes = [
          for (final member in members)
            if (member[field] case final String address when address.isNotEmpty)
              '$address/$prefixLength',
        ];
        if (prefixes.isNotEmpty) {
          memberRules.add({
            'action': 'accept',
            'ipProto': protocol,
            'srcPrefixes': prefixes,
            'dstPrefixes': prefixes,
          });
        }
      }
      expect(rows(snapshot['packetFilter']), [
        ...memberRules,
        rows(original['packetFilter']).last,
      ]);
      expect(snapshot['expiresAt'], original['expiresAt']);
      expect(await node.list('requests'), isEmpty);
      final keys = await node.list('key-list');
      expect(
        keys
            .where((key) => key['label'] == 'trusted-node-local')
            .single['revoked'],
        isTrue,
      );
      expect(await enrollSigningDevice(), contains('enrollment verified'));
      final retried = await admin.call('GET', '/policy/active') as Json;
      expect((retried['snapshot'] as Json)['version'], pairedVersion + 2);
      expect((await node.list('key-list')).length, keys.length);
    },
    skip: skip,
  );
}
