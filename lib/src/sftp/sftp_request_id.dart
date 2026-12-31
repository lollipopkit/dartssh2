class SftpRequestId {
  static const max = 0xFFFFFFFF;

  /// Creates a sequential request ID generator seeded at [initial].
  SftpRequestId({int initial = 0}) : _id = initial % max;

  int _id;

  int get next {
    final current = _id;
    _id = (_id + 1) % max;
    return current;
  }
}
