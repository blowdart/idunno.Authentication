// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace idunno.Authentication.Certificate
{
    /// <summary>Provides certificate inspection helpers for the legacy handler.</summary>
    public static class X509Certificate2Extensions
    {
        /// <summary>Checks whether the certificate's subject and issuer names are the same.</summary>
        /// <param name="certificate">The certificate to inspect.</param>
        /// <returns><see langword="true"/> if the names match. This does not verify the certificate's signature.</returns>
        public static bool IsSelfSigned(this X509Certificate2 certificate)
        {
            if (certificate == null)
            {
                throw new ArgumentNullException(nameof(certificate));
            }

            return certificate.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData);
        }

        /// <summary>Computes the SHA-256 thumbprint of the certificate.</summary>
        /// <param name="certificate">The certificate to hash.</param>
        /// <returns>The lowercase hexadecimal thumbprint.</returns>
        public static string SHA256Thumprint(this X509Certificate2 certificate)
        {
            if (certificate == null)
            {
                throw new ArgumentNullException(nameof(certificate));
            }

            using (var hasher = SHA256.Create())
            {
                var certificateHash = hasher.ComputeHash(certificate.RawData);
                string hashAsString = string.Empty;
                foreach (byte hashByte in certificateHash)
                {
                    hashAsString += hashByte.ToString("x2", CultureInfo.InvariantCulture);
                }

                return hashAsString;
            }
        }
    }
}
