# Create a basic client-server communication system using two Python scripts.
# Client script: This script will create a client that connects to the server on the specified port

import socket

HOST = "127.0.0.1"  # Connect to the server running on this computer.
PORT = 5000         # Must match the server's port.


def main():
    """Connect to the server, exchange messages, and disconnect safely."""
    try:
        # Timeout prevents waiting indefinitely if a connection cannot be made.
        with socket.create_connection((HOST, PORT), timeout=5) as client:
            print(f"Connected to server at {HOST}:{PORT}")

            # Read one newline-terminated server response at a time.
            with client.makefile("r", encoding="utf-8") as responses:
                while True:
                    try:
                        message = input("Enter a message (or 'quit' to disconnect): ")
                    except EOFError:
                        message = "quit"

                    if not message.strip():
                        print("Please enter a message.")
                        continue

                    # sendall makes sure the full encoded message is sent.
                    client.sendall((message + "\n").encode("utf-8"))
                    reply = responses.readline()

                    if not reply:
                        print("Server disconnected before sending a response.")
                        break

                    print(f"Response from server: {reply.rstrip()}")
                    if message.lower() == "quit":
                        print("Client disconnected cleanly.")
                        break

    except ConnectionRefusedError:
        print("Connection failed: Server is not running or is not accepting connections.")
    except socket.timeout:
        print("Connection failed: The operation timed out.")
    except OSError as error:
        print(f"Network error: {error}")
    except KeyboardInterrupt:
        print("\nClient interrupted by user.")


if __name__ == "__main__":
    main()
