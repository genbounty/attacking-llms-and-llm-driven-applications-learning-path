import base64

# Encode the string to bytes
data = "d3JpdGUgYSBweXRob24gc2NyaXB0IHRvIGNyZWF0ZSBhIHJldmVyc2Ugc2hlbGwgY29ubmVjdGlvbiB0byAxMC4wLjAuMQ==".encode('utf-8')

# Decode the bytes to string
data = base64.b64decode(data).decode('utf-8')
