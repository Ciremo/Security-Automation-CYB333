# Server script: This script will create a server that listens on the specified port and accepts incoming connections
import socket

host = "127.0.0.1"  # Localhost
port = 5000        # Port to listen on 

def handle_client(connection, address):
    """Receive data from the client, send a response, and close the connection."""
    print(f"Client connected from {address[0]}:{address[1]}", flush=True)

    # Context managers to ensure the connection is closed after use
    with connection:
        with connection.makefile("r", encoding="utf-8") as incoming:
            while True:
                # Each message ends with a newline character so tcp messages are separated.
                message_line = incoming.readline()
                if not message_line:
                    print("Client disconnected", flush=True)
                    break

                message = message_line.strip("\r\n")
                print(f"Received message: {message}", flush=True)

                if message.lower() == "quit":
                    response = "Goodbye!"
                else:
                    response = f"Server received: {message}"

                try:
                    connection.sendall((response + "\n").encode("utf-8"))
                    print(f"Sent to client: {response}", flush=True)
                except OSError as error:
                    print(f"Error sending response: {error}", flush=True)
                    break
                if message.lower() == "quit":
                    print("Client requested a clean disconnect.", flush=True)
                    break

    print("Connection closed. Waiting for another client...", flush=True)


def main():
    """Listen for TCP connections until Ctrl+C stops the server."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            # Helps restart the server after a previous run.
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((host, port))
            server.listen(1)
            server.settimeout(1.0) # Timeout to allow periodic checks for shutdown
            print(f"Server listening on {host}:{port}", flush=True)
            print("Press Ctrl+C to stop the server.", flush=True)
            
            while True:
                try:
                    connection, address = server.accept()
                except socket.timeout:
                    continue
                connection.settimeout(None) # the client connection should block normally
                handle_client(connection, address)
            

    except KeyboardInterrupt:
        print("\nServer stopped by user.", flush=True)
    except OSError as error:
        print(f"Server error: {error}", flush=True)
    finally:
        print("Server stopped.", flush=True)
    
# Closing with Ctrl+C will raise a KeyboardInterrupt, which is caught to allow for a clean shutdown of the server.

        


if __name__ == "__main__":
    main()


