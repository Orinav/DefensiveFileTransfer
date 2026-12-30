MINIMAL_PORT = 1
MAXIMAL_PORT = 65535
DEFAULT_PORT = 1369
PORT_FILE_NAME = "port.info"
DEFAULT_PORT_MESSAGE = f"using the default port {DEFAULT_PORT}."


def read_port():
    """Reads the port number from port.info.
    If the file is missing or the port isn't valid,
    it prints a warning and uses the default port instead.
    """
    try:
        with open(PORT_FILE_NAME, "r") as file:
            file_content = file.read()
            port = int(file_content)
    except FileNotFoundError:
        print(f"The file {PORT_FILE_NAME} doesn't exist, "
              f"{DEFAULT_PORT_MESSAGE}")
        return DEFAULT_PORT
    except OSError:
        print(f"The reading of the file {PORT_FILE_NAME} has failed, "
              f"{DEFAULT_PORT_MESSAGE}")
        return DEFAULT_PORT
    except ValueError:
        print(f"The content of the file {PORT_FILE_NAME} isn't a number, "
              f"{DEFAULT_PORT_MESSAGE}")
        return DEFAULT_PORT

    if port < MINIMAL_PORT or port > MAXIMAL_PORT:
        print(f"port {port} is out of the legal port range, "
              f"{DEFAULT_PORT_MESSAGE}")
        return DEFAULT_PORT
    return port
