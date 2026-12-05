using System.Security.Cryptography;

var hash = SHA256.HashData(new byte[0]);
using var rsa = RSA.Create(3072);
