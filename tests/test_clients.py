import uuid

from clients import Client, ClientRegistry, IncomingFile, ReceivedFile


def check(name, condition):
    if condition:
        print(f"{name}: PASSED")
    else:
        print(f"{name}: FAILED")


def raises_value_error(function, *arguments):
    try:
        function(*arguments)
    except ValueError:
        return True
    return False


def new_incoming_file(content_size=30, total_packets=3):
    return IncomingFile("a.bin", b"a.bin" + bytes(250), content_size, 25,
                        total_packets)


# ---------- IncomingFile ----------

def test_packets_in_order():
    incoming = new_incoming_file()
    incoming.add_packet(1, b"A" * 10)
    incoming.add_packet(2, b"B" * 10)
    incoming.add_packet(3, b"C" * 10)
    check("test_packets_in_order",
          incoming.get_content() == b"A" * 10 + b"B" * 10 + b"C" * 10)


def test_complete_only_after_the_last_packet():
    incoming = new_incoming_file()
    states = [incoming.is_complete()]
    incoming.add_packet(1, b"A" * 10)
    states.append(incoming.is_complete())
    incoming.add_packet(2, b"B" * 10)
    states.append(incoming.is_complete())
    incoming.add_packet(3, b"C" * 10)
    states.append(incoming.is_complete())
    check("test_complete_only_after_the_last_packet",
          states == [False, False, False, True])


def test_a_packet_is_skipped():
    incoming = new_incoming_file()
    incoming.add_packet(1, b"A" * 10)
    check("test_a_packet_is_skipped",
          raises_value_error(incoming.add_packet, 3, b"C" * 10))


def test_the_same_packet_twice():
    incoming = new_incoming_file()
    incoming.add_packet(1, b"A" * 10)
    check("test_the_same_packet_twice",
          raises_value_error(incoming.add_packet, 1, b"A" * 10))


def test_the_first_packet_is_not_number_one():
    incoming = new_incoming_file()
    check("test_the_first_packet_is_not_number_one",
          raises_value_error(incoming.add_packet, 2, b"B" * 10))


def test_too_much_content():
    incoming = new_incoming_file(content_size=10, total_packets=2)
    too_much_at_once = raises_value_error(incoming.add_packet, 1, b"A" * 11)
    incoming.add_packet(1, b"A" * 6)
    too_much_in_total = raises_value_error(incoming.add_packet, 2, b"B" * 5)
    check("test_too_much_content", too_much_at_once and too_much_in_total)


def test_exactly_the_declared_size():
    incoming = new_incoming_file(content_size=10, total_packets=2)
    incoming.add_packet(1, b"A" * 6)
    incoming.add_packet(2, b"B" * 4)
    check("test_exactly_the_declared_size",
          incoming.is_complete() and len(incoming.get_content()) == 10)


def test_less_content_than_declared():
    incoming = new_incoming_file(content_size=30, total_packets=1)
    incoming.add_packet(1, b"A" * 10)
    check("test_less_content_than_declared",
          incoming.is_complete()
          and raises_value_error(incoming.get_content))


def test_same_file_as():
    incoming = new_incoming_file()
    same = incoming.same_file_as("a.bin", 30, 25, 3)
    other_name = incoming.same_file_as("b.bin", 30, 25, 3)
    other_content_size = incoming.same_file_as("a.bin", 31, 25, 3)
    other_original_size = incoming.same_file_as("a.bin", 30, 26, 3)
    other_total = incoming.same_file_as("a.bin", 30, 25, 4)
    check("test_same_file_as",
          same and not other_name and not other_content_size
          and not other_original_size and not other_total)


def test_many_packets():
    # a file of about 5 MB, in 80 packets of 64 KB
    packet_size = 64 * 1024
    incoming = IncomingFile("big.bin", bytes(255), 80 * packet_size, 1, 80)
    for number in range(1, 81):
        incoming.add_packet(number, bytes([number]) * packet_size)
    content = incoming.get_content()
    check("test_many_packets",
          incoming.is_complete() and len(content) == 80 * packet_size
          and content[:3] == b"\x01\x01\x01" and content[-1] == 80)


# ---------- ReceivedFile and Client ----------

def test_received_file_is_not_verified_at_first():
    received = ReceivedFile("a.bin", "folder/a.bin")
    check("test_received_file_is_not_verified_at_first",
          received.file_name == "a.bin" and received.path == "folder/a.bin"
          and received.verified is False)


def test_new_client():
    client = Client(b"\x01" * 16, "Ori")
    check("test_new_client",
          client.client_id == b"\x01" * 16 and client.name == "Ori"
          and client.public_key is None and client.aes_key is None
          and client.incoming_file is None and client.files == {})


def test_start_and_cancel_a_file():
    client = Client(b"\x01" * 16, "Ori")
    incoming = client.start_file("a.bin", bytes(255), 30, 25, 3)
    started = (client.incoming_file is incoming
               and incoming.file_name == "a.bin" and incoming.next_packet == 1)
    client.cancel_file()
    check("test_start_and_cancel_a_file",
          started and client.incoming_file is None)


def test_a_new_file_replaces_the_old_one():
    client = Client(b"\x01" * 16, "Ori")
    client.start_file("a.bin", bytes(255), 30, 25, 3)
    client.incoming_file.add_packet(1, b"A" * 10)
    client.start_file("a.bin", bytes(255), 30, 25, 3)
    check("test_a_new_file_replaces_the_old_one",
          client.incoming_file.next_packet == 1
          and client.incoming_file.received_size == 0)


def test_add_pending_file():
    client = Client(b"\x01" * 16, "Ori")
    received = client.add_pending_file("a.bin", "pending/a.bin")
    check("test_add_pending_file",
          client.pending_files["a.bin"] is received
          and received.verified is False and client.files == {})


def test_verify_file():
    client = Client(b"\x01" * 16, "Ori")
    received = client.add_pending_file("a.bin", "pending/a.bin")
    client.verify_file("a.bin", "folder/a.bin")
    check("test_verify_file",
          client.files["a.bin"] is received and received.verified is True
          and received.path == "folder/a.bin" and client.pending_files == {})


def test_a_pending_file_does_not_replace_a_verified_one():
    client = Client(b"\x01" * 16, "Ori")
    old = client.add_pending_file("a.bin", "pending/a.bin")
    client.verify_file("a.bin", "folder/a.bin")
    client.add_pending_file("a.bin", "pending/a.bin")
    check("test_a_pending_file_does_not_replace_a_verified_one",
          client.files["a.bin"] is old and old.verified is True)


# ---------- ClientRegistry ----------

def test_register():
    registry = ClientRegistry()
    client = registry.register("Ori")
    check("test_register",
          isinstance(client, Client) and client.name == "Ori"
          and isinstance(client.client_id, bytes)
          and len(client.client_id) == 16
          and client.public_key is None and client.aes_key is None)


def test_the_id_is_a_random_uuid():
    # the assignment asks for a UUID; version 4 is the random one
    client = ClientRegistry().register("Ori")
    check("test_the_id_is_a_random_uuid",
          uuid.UUID(bytes=client.client_id).version == 4)


def test_every_client_gets_a_different_id():
    registry = ClientRegistry()
    ids = []
    for number in range(200):
        ids.append(registry.register(f"user{number}").client_id)
    check("test_every_client_gets_a_different_id",
          len(set(ids)) == 200 and len(registry.clients) == 200)


def test_find_by_id():
    registry = ClientRegistry()
    first = registry.register("Ori")
    second = registry.register("Dana")
    check("test_find_by_id",
          registry.find_by_id(first.client_id) is first
          and registry.find_by_id(second.client_id) is second)


def test_find_an_unknown_id():
    registry = ClientRegistry()
    registry.register("Ori")
    check("test_find_an_unknown_id",
          registry.find_by_id(b"\x99" * 16) is None
          and registry.find_by_id(b"") is None)


def test_the_same_name_twice():
    registry = ClientRegistry()
    first = registry.register("Ori")
    refused = raises_value_error(registry.register, "Ori")
    check("test_the_same_name_twice",
          refused and len(registry.clients) == 1
          and registry.find_by_id(first.client_id) is first)


def test_names_are_case_sensitive():
    registry = ClientRegistry()
    registry.register("Ori")
    other = registry.register("ori")
    check("test_names_are_case_sensitive", other.name == "ori")


def test_two_registries_are_separate():
    first_registry = ClientRegistry()
    second_registry = ClientRegistry()
    first_registry.register("Ori")
    check("test_two_registries_are_separate",
          len(second_registry.clients) == 0
          and second_registry.register("Ori").name == "Ori")


def run(test_function):
    # a test that crashes is reported as FAILED, with the reason
    try:
        test_function()
    except Exception as err:
        print(f"{test_function.__name__}: FAILED, it crashed with "
              f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    run(test_packets_in_order)
    run(test_complete_only_after_the_last_packet)
    run(test_a_packet_is_skipped)
    run(test_the_same_packet_twice)
    run(test_the_first_packet_is_not_number_one)
    run(test_too_much_content)
    run(test_exactly_the_declared_size)
    run(test_less_content_than_declared)
    run(test_same_file_as)
    run(test_many_packets)
    run(test_received_file_is_not_verified_at_first)
    run(test_new_client)
    run(test_start_and_cancel_a_file)
    run(test_a_new_file_replaces_the_old_one)
    run(test_add_pending_file)
    run(test_verify_file)
    run(test_a_pending_file_does_not_replace_a_verified_one)
    run(test_register)
    run(test_the_id_is_a_random_uuid)
    run(test_every_client_gets_a_different_id)
    run(test_find_by_id)
    run(test_find_an_unknown_id)
    run(test_the_same_name_twice)
    run(test_names_are_case_sensitive)
    run(test_two_registries_are_separate)
