# An example the scanner must find. The text decodes to: print("hello")
import base64

exec(base64.b64decode("cHJpbnQoImhlbGxvIik="))
