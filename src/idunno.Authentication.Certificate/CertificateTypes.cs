// Copyright (c) Barry Dorrans. All rights reserved.
// Licensed under the Apache License, Version 2.0. See License.txt in the project root for license information.

using System;

namespace idunno.Authentication.Certificate
{
    /// <summary>Specifies which types of client certificates can be authenticated.</summary>
    [Flags]
    public enum CertificateTypes
    {
        /// <summary>A certificate that chains to a trusted authority.</summary>
        Chained = 1,

        /// <summary>A certificate issued to itself.</summary>
        SelfSigned = 2,

        /// <summary>Both chained and self-signed certificates.</summary>
        All = 3
    }
}
