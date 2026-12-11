//! Items and aliases to assist in migrating from 5.7.0 to 6.0.0.
//!
//! Note this isn't enough to make the upgrade a minor patch, actual migration
//! from end users is almost certainly still required.
//! The goal of this module is to _try_ and catch compiler errors, and instead
//! provide more helpful warnings.

use crate::{Algorithm, Builder, Secret, SecretParseError, Totp, TotpError};

#[deprecated(since = "6.0.0", note = "renamed to `Totp` to be more idiomatic")]
pub type TOTP = Totp;

#[deprecated(since = "6.0.0", note = "replaced by `Builder`")]
pub type Rfc6238 = Builder;

#[deprecated(since = "6.0.0", note = "replaced by `TotpError`")]
pub type Rfc6238Error = TotpError;

#[deprecated(since = "6.0.0", note = "replaced by `TotpError`")]
pub type TotpUrlError = TotpError;

impl Totp {
    /// Creates a new [`Totp`], checking that the values are RFC-compliant.
    ///
    /// Replaced by [`Builder::new`] followed by [`Builder::build`].
    ///
    /// # Errors
    ///
    /// Returns an error if the digits are invalid for the algorithm, the secret is
    /// shorter than 128 bits, the step is zero, or the account name or issuer
    /// contains `:`. An empty account name is accepted, but prevents URL generation.
    #[cfg(feature = "otpauth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "otpauth")))]
    #[deprecated(since = "6.0.0", note = "use `Builder::new` instead")]
    pub fn new(
        algorithm: Algorithm,
        digits: usize,
        skew: u8,
        step: u64,
        secret: alloc::vec::Vec<u8>,
        issuer: Option<alloc::string::String>,
        account_name: alloc::string::String,
    ) -> Result<Totp, TotpError> {
        let builder = Builder::new()
            .with_algorithm(algorithm)
            .with_digits(digits.try_into().unwrap_or(u8::MAX))
            .with_skew(skew.into())
            .with_step_duration(step as _)
            .with_secret(secret)
            .with_account_name(account_name);

        let builder = match issuer {
            Some(issuer) => builder.with_issuer(Some(issuer)),
            None => builder,
        };

        builder.build()
    }

    /// Creates a new [`Totp`], checking that the values are RFC-compliant.
    ///
    /// Replaced by [`Builder::new`] followed by [`Builder::build`].
    ///
    /// # Errors
    ///
    /// Returns an error if the digits are invalid for the algorithm, the secret is
    /// shorter than 128 bits, or the step is zero.
    #[cfg(all(not(feature = "otpauth"), feature = "alloc"))]
    #[cfg_attr(docsrs, doc(cfg(all(not(feature = "otpauth"), feature = "alloc"))))]
    #[deprecated(since = "6.0.0", note = "use `Builder::new` instead")]
    pub fn new(
        algorithm: Algorithm,
        digits: usize,
        skew: u8,
        step: u64,
        secret: alloc::vec::Vec<u8>,
    ) -> Result<Totp, TotpError> {
        let builder = Builder::new()
            .with_algorithm(algorithm)
            .with_digits(digits.try_into().unwrap_or(u8::MAX))
            .with_skew(skew.into())
            .with_step_duration(step as _)
            .with_secret(secret);

        builder.build()
    }

    /// Creates a new [`Totp`] without checking that the values are RFC-compliant.
    ///
    /// Replaced by [`Builder::new`] followed by [`Builder::build_noncompliant`].
    #[cfg(feature = "otpauth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "otpauth")))]
    #[deprecated(since = "6.0.0", note = "use `Builder::new` instead")]
    #[must_use]
    pub fn new_unchecked(
        algorithm: Algorithm,
        digits: usize,
        skew: u8,
        step: u64,
        secret: alloc::vec::Vec<u8>,
        issuer: Option<alloc::string::String>,
        account_name: alloc::string::String,
    ) -> Totp {
        let builder = Builder::new()
            .with_algorithm(algorithm)
            .with_digits(digits.try_into().unwrap_or(u8::MAX))
            .with_skew(skew.into())
            .with_step_duration(step as _)
            .with_secret(secret)
            .with_account_name(account_name);

        let builder = match issuer {
            Some(issuer) => builder.with_issuer(Some(issuer)),
            None => builder,
        };

        builder.build_noncompliant()
    }

    /// Creates a new [`Totp`] without checking that the values are RFC-compliant.
    ///
    /// Replaced by [`Builder::new`] followed by [`Builder::build_noncompliant`].
    #[cfg(all(not(feature = "otpauth"), feature = "alloc"))]
    #[cfg_attr(docsrs, doc(cfg(all(not(feature = "otpauth"), feature = "alloc"))))]
    #[deprecated(since = "6.0.0", note = "use `Builder::new` instead")]
    #[must_use]
    pub fn new_unchecked(
        algorithm: Algorithm,
        digits: usize,
        skew: u8,
        step: u64,
        secret: alloc::vec::Vec<u8>,
    ) -> Totp {
        let builder = Builder::new()
            .with_algorithm(algorithm)
            .with_digits(digits.try_into().unwrap_or(u8::MAX))
            .with_skew(skew.into())
            .with_step_duration(step as _)
            .with_secret(secret);

        builder.build_noncompliant()
    }

    /// Builds a [`Totp`] from a [`Builder`], checking that the values are RFC-compliant.
    ///
    /// Replaced by [`Builder::build`].
    ///
    /// # Errors
    ///
    /// Returns any validation error from [`Builder::build`].
    #[deprecated(since = "6.0.0", note = "use `Builder::build` instead")]
    pub fn from_rfc6238(builder: Builder) -> Result<Totp, TotpError> {
        builder.build()
    }

    /// Creates a new Steam [`Totp`] without checking that the values are valid.
    ///
    /// Replaced by [`Builder::new_steam`].
    #[cfg(all(feature = "steam", feature = "otpauth"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "steam", feature = "otpauth"))))]
    #[deprecated(
        since = "6.0.0",
        note = "use `Builder::new_steam`, `Builder::with_secret`, and `Builder::with_account_name` instead"
    )]
    #[must_use]
    pub fn new_steam(secret: alloc::vec::Vec<u8>, account_name: alloc::string::String) -> Totp {
        Builder::new_steam()
            .with_secret(secret)
            .with_account_name(account_name)
            .build_noncompliant()
    }

    /// Creates a new Steam [`Totp`] without checking that the values are valid.
    ///
    /// Replaced by [`Builder::new_steam`].
    #[cfg(all(feature = "steam", not(feature = "otpauth"), feature = "alloc"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(feature = "steam", not(feature = "otpauth"), feature = "alloc")))
    )]
    #[deprecated(
        since = "6.0.0",
        note = "use `Builder::new_steam` and `Builder::with_secret` instead"
    )]
    #[must_use]
    pub fn new_steam(secret: alloc::vec::Vec<u8>) -> Totp {
        Builder::new_steam()
            .with_secret(secret)
            .build_noncompliant()
    }

    /// Returns the secret encoded as unpadded base32.
    ///
    /// Replaced by [`Totp::secret`] followed by [`Secret::to_base32`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[deprecated(
        since = "6.0.0",
        note = "use `Totp::secret` and `Secret::to_base32` instead"
    )]
    #[must_use]
    pub fn get_secret_base32(&self) -> alloc::string::String {
        self.secret().to_base32()
    }

    /// Returns the `otpauth://` URL for this [`Totp`].
    ///
    /// Replaced by [`Totp::to_url`], which returns a [`Result`] instead of panicking.
    ///
    /// # Panics
    ///
    /// Panics if the account name is empty or contains a `:`.
    #[cfg(feature = "otpauth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "otpauth")))]
    #[deprecated(since = "6.0.0", note = "use `Totp::to_url` instead")]
    #[must_use]
    pub fn get_url(&self) -> alloc::string::String {
        self.to_url().unwrap()
    }

    /// Returns a base64-encoded PNG QR code of the `otpauth://` URL.
    ///
    /// Replaced by [`Totp::to_qr_base64`], which returns a [`TotpError`] instead of a
    /// [`String`](alloc::string::String).
    ///
    /// # Errors
    ///
    /// Returns an error string if the account name is empty or contains a `:`,
    /// or if QR code generation fails, including when the URL is too long to encode.
    #[cfg(feature = "qr")]
    #[cfg_attr(docsrs, doc(cfg(feature = "qr")))]
    #[deprecated(since = "6.0.0", note = "use `Totp::to_qr_base64` instead")]
    pub fn get_qr_base64(&self) -> Result<alloc::string::String, alloc::string::String> {
        self.to_qr_base64().map_err(|e| alloc::format!("{e}"))
    }

    /// Returns a PNG QR code of the `otpauth://` URL as bytes.
    ///
    /// Replaced by [`Totp::to_qr_png`], which returns a [`TotpError`] instead of a
    /// [`String`](alloc::string::String).
    ///
    /// # Errors
    ///
    /// Returns an error string if the account name is empty or contains a `:`,
    /// or if QR code generation fails, including when the URL is too long to encode.
    #[cfg(feature = "qr")]
    #[cfg_attr(docsrs, doc(cfg(feature = "qr")))]
    #[deprecated(since = "6.0.0", note = "use `Totp::to_qr_png` instead")]
    pub fn get_qr_png(&self) -> Result<alloc::vec::Vec<u8>, alloc::string::String> {
        self.to_qr_png().map_err(|e| alloc::format!("{e}"))
    }
}

impl Secret {
    /// Generates a random 160-bit secret.
    ///
    /// Replaced by [`Secret::generate`].
    #[cfg(feature = "gen_secret")]
    #[cfg_attr(docsrs, doc(cfg(feature = "gen_secret")))]
    #[deprecated(since = "6.0.0", note = "use `Secret::generate` instead")]
    #[must_use]
    pub fn generate_secret() -> Self {
        Self::generate()
    }

    /// Returns a copy of the raw secret bytes.
    ///
    /// Replaced by [`Secret::as_bytes`].
    ///
    /// # Errors
    ///
    /// This method always succeeds; the result type is retained for migration compatibility.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[deprecated(since = "6.0.0", note = "use `Secret::as_bytes` instead")]
    pub fn to_bytes(&self) -> Result<alloc::vec::Vec<u8>, SecretParseError> {
        Ok(self.as_bytes().to_vec())
    }

    /// Returns a clone of this secret.
    ///
    /// [`Secret`] no longer distinguishes raw and encoded secrets;
    /// use [`Secret::as_bytes`] instead.
    ///
    /// # Errors
    ///
    /// This method always succeeds; the result type is retained for migration compatibility.
    #[deprecated(since = "6.0.0", note = "use `Secret::as_bytes` instead")]
    pub fn to_raw(&self) -> Result<Self, SecretParseError> {
        Ok(self.clone())
    }

    /// Returns a clone of this secret.
    ///
    /// [`Secret`] no longer distinguishes raw and encoded secrets;
    /// use [`Secret::to_base32`] instead.
    #[deprecated(since = "6.0.0", note = "use `Secret::to_base32` instead")]
    #[must_use]
    pub fn to_encoded(&self) -> Self {
        self.clone()
    }
}

impl Builder {
    /// Only present to mirror [`Rfc6238`] during migration.
    /// See [`Builder::with_secret`] for more details on the values that would be used here.
    ///
    /// # Errors
    ///
    /// This method always succeeds; validation is deferred to [`Builder::build`].
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    #[deprecated(
        since = "6.0.0",
        note = "use `Builder::new` and `Builder::with_secret` instead"
    )]
    pub fn with_defaults(secret: alloc::vec::Vec<u8>) -> Result<Builder, TotpError> {
        Ok(Builder::new().with_secret(secret))
    }

    /// Only present to mirror [`Rfc6238`] during migration.
    /// See [`Builder::with_digits`] for more details on this value.
    ///
    /// # Errors
    ///
    /// This method always succeeds; validation is deferred to [`Builder::build`].
    #[deprecated(since = "6.0.0", note = "use `Builder::with_digits` instead")]
    pub fn digits(&mut self, value: usize) -> Result<(), TotpError> {
        *self = core::mem::take(self).with_digits(value.try_into().unwrap_or(u8::MAX));
        Ok(())
    }

    /// Only present to mirror [`Rfc6238`] during migration.
    /// See [`Builder::with_issuer`] for more details on this value.
    #[cfg(feature = "otpauth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "otpauth")))]
    #[deprecated(since = "6.0.0", note = "use `Builder::with_issuer` instead")]
    pub fn issuer(&mut self, value: alloc::string::String) {
        *self = core::mem::take(self).with_issuer(Some(value));
    }

    /// Only present to mirror [`Rfc6238`] during migration.
    /// See [`Builder::with_account_name`] for more details on this value.
    #[cfg(feature = "otpauth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "otpauth")))]
    #[deprecated(since = "6.0.0", note = "use `Builder::with_account_name` instead")]
    pub fn account_name(&mut self, value: alloc::string::String) {
        *self = core::mem::take(self).with_account_name(value);
    }
}
