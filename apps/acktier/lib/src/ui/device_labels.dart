import '../services/center.dart';

String deviceNameWithAlias(Json device, String name) {
  final alias = device['hostname'];
  if (alias is! String || alias.isEmpty || alias == name) return name;
  return '$name ($alias)';
}
