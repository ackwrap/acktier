import 'dart:io';

import 'package:acktier_app/src/services/center.dart';
import 'package:acktier_app/src/services/local_node.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('legacy daemon reports unsupported desktop shutdown', () async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    addTearDown(() => server.close(force: true));
    final requests = <String>[];
    server.listen((request) async {
      requests.add('${request.method} ${request.uri.path}');
      switch (request.uri.path) {
        case '/local/v1/status':
          request.response.write('{"state":"Running"}');
        default:
          request.response
            ..statusCode = HttpStatus.notFound
            ..write('404 page not found\n');
      }
      await request.response.close();
    });
    final client = LocalNodeClient(
      baseUrl: 'http://127.0.0.1:${server.port}',
      token: 'test-token',
    );
    addTearDown(client.close);

    expect((await client.status())['state'], 'Running');
    expect(await client.daemonInstance(), isNull);
    await expectLater(
      client.shutdown(),
      throwsA(
        isA<AppFailure>().having(
          (error) => error.code,
          'code',
          'daemon_shutdown_unsupported',
        ),
      ),
    );
    expect(requests, [
      'GET /local/v1/status',
      'GET /local/v1/daemon',
      'POST /local/v1/shutdown',
    ]);
  });
}
