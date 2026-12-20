defmodule AuthKit.Auth do
  import Ecto.Query
  import Ecto.Changeset

  alias AuthKit.UserToken
  alias AuthKit.Repo

  @user AuthKit.Config.user_schema()
  @identity AuthKit.Config.identity_schema()
  @lower_email_index :users_lower_email_index

  @doc """
  The address is trimmed and downcased, then matched with `lower(email)`.
  """
  def fetch_user_by_email(email, opts \\ []) do
    email = AuthKit.Email.normalize(email)

    user =
      Repo.one(
        from u in AuthKit.Config.user_schema(),
          where: fragment("lower(?)", u.email) == ^email
      )

    if preload = Keyword.get(opts, :preload) do
      user |> Repo.preload(preload)
    else
      user
    end
  end

  @doc """
  Gets the user with the given signed token.
  """
  def fetch_user_by_session_token(token) do
    {:ok, query} = UserToken.verify_session_token_query(token)
    Repo.one(query)
  end

  @doc """
  Create a user.

  It is important to validate the length of email.
  Otherwise databases may truncate the email without warnings, which
  could lead to unpredictable or insecure behaviour. 

  ## Options

    * `:validate_email` - Validates the uniqueness of the email, in case
      you don't want to validate the uniqueness of the email (like when
      using this changeset for validations on a LiveView form before
      submitting the form), this option can be set to `false`.
      Defaults to `true`.
  """
  def create_user(attrs, opts \\ []) do
    struct(@user)
    |> cast(attrs, [:email, :name, :avatar_url, :phone_number, :phone_verified_at])
    |> validate_required([:email, :name])
    |> validate_email(opts)
    |> Repo.insert!()
  end

  @doc """
  Link user to identity.

  It is important to validate the length of the password.
  Long passwords may be very expensive to hash for certain algorithms.

  ## Options

    * `:hash_password` - Hashes the password so it can be stored securely
      in the database and ensures the password field is cleared to prevent
      leaks in the logs. If password hashing is not needed and clearing the
      password field is not desired (like when using this changeset for
      validations on a LiveView form), this option can be set to `false`.
      Defaults to `true`.

  """
  def link_identity(attrs, opts \\ []) do
    struct(@identity)
    |> cast(attrs, [
      :user_id,
      :provider,
      :identity,
      :password,
      :access_token,
      :refresh_token,
      :access_token_expires_at,
      :refresh_token_expires_at,
      :scope,
      :id_token,
      :state,
      :provider_meta
    ])
    |> validate_required([:user_id, :provider, :identity])
    |> validate_password(opts)
    |> unique_constraint(:identity, name: :identities_provider_identity_index)
    |> Repo.insert()
  end

  @doc """
  Updates a user tokens or create a new identity for the user.

  ## Examples

      iex> update_tokens(attrs)
      {:ok, %User{}}

      iex> update_tokens(attrs, [])
      {:error, %Ecto.Changeset{}}

  """
  def update_user_tokens(user, attrs, _opts \\ []) when is_struct(user, @user) do
    if identity = get_user_identity_by_provider(user, attrs.provider) do
      {:ok, _identity} = update_identity_tokens(identity, attrs)
      {:ok, Repo.preload(user, :identities, force: true)}
    else
      case link_identity(Map.put(attrs, :user_id, user.id)) do
        {:ok, _identity} -> {:ok, Repo.preload(user, :identities, force: true)}
        {:error, changeset} -> {:error, changeset}
      end
    end
  end

  defp update_identity_tokens(identity, attrs) when is_struct(identity, @identity) do
    # We do not want to update fields to nil
    attrs = Enum.reject(attrs, fn {_, v} -> is_nil(v) end) |> Map.new()

    identity
    |> cast(attrs, [
      :access_token,
      :refresh_token,
      :access_token_expires_at,
      :refresh_token_expires_at,
      :scope,
      :id_token,
      :state,
      :provider_meta
    ])
    |> Repo.update()
  end

  @spec get_user_identity_by_provider(struct(), binary()) :: struct() | nil
  def get_user_identity_by_provider(%{id: id} = user, provider) when is_struct(user, @user) do
    Repo.one(
      from idn in AuthKit.Config.identity_schema(),
        where:
          idn.user_id == ^id and
            idn.provider == ^to_string(provider)
    )
  end

  def generate_session_token(user) when is_struct(user, @user) do
    {token, user_token} = UserToken.build_session_token(user)
    Repo.insert!(user_token)
    token
  end

  @doc """
  Deletes the signed token with the given context.
  """
  def delete_session_token(token) do
    Repo.delete_all(UserToken.by_token_and_context_query(token, "session"))
    :ok
  end

  @doc """
  Creates an API key for `user`. See `AuthKit.ApiKey.create_api_key/2`.
  """
  def create_api_key(user, opts \\ []), do: AuthKit.ApiKey.create_api_key(user, opts)

  @doc """
  Checks an API key. See `AuthKit.ApiKey.verify_api_key/2`.
  """
  def verify_api_key(key, opts \\ []), do: AuthKit.ApiKey.verify_api_key(key, opts)

  @doc """
  Returns one API key without its secret. See `AuthKit.ApiKey.get_api_key/2`.
  """
  def get_api_key(user, id), do: AuthKit.ApiKey.get_api_key(user, id)

  @doc """
  Updates an API key's name or enabled flag. See `AuthKit.ApiKey.update_api_key/3`.
  """
  def update_api_key(user, id, opts \\ []), do: AuthKit.ApiKey.update_api_key(user, id, opts)

  @doc """
  Lists API keys without secrets. See `AuthKit.ApiKey.list_api_keys/2`.
  """
  def list_api_keys(user, opts \\ []), do: AuthKit.ApiKey.list_api_keys(user, opts)

  @doc """
  Deletes one API key. See `AuthKit.ApiKey.delete_api_key/2`.
  """
  def delete_api_key(user, id), do: AuthKit.ApiKey.delete_api_key(user, id)

  @doc """
  Deletes one API key. Same as `delete_api_key/2`.
  """
  def revoke_api_key(user, id), do: AuthKit.ApiKey.revoke_api_key(user, id)

  @doc """
  Deletes expired API keys. See `AuthKit.ApiKey.delete_all_expired_api_keys/1`.
  """
  def delete_all_expired_api_keys(opts \\ []),
    do: AuthKit.ApiKey.delete_all_expired_api_keys(opts)

  @doc """
  Starts an OAuth 2.0 device authorization. See `AuthKit.Device.request_device_authorization/1`.
  """
  def request_device_authorization(opts \\ []),
    do: AuthKit.Device.request_device_authorization(opts)

  @doc """
  Loads a device grant for the approval page. See `AuthKit.Device.get_device_authorization/2`.
  """
  def get_device_authorization(user, user_code),
    do: AuthKit.Device.get_device_authorization(user, user_code)

  @doc """
  Approves a device grant for `user`. See `AuthKit.Device.approve_device_authorization/3`.
  """
  def approve_device_authorization(user, user_code, opts \\ []),
    do: AuthKit.Device.approve_device_authorization(user, user_code, opts)

  @doc """
  Denies a device grant. See `AuthKit.Device.deny_device_authorization/2`.
  """
  def deny_device_authorization(user, user_code),
    do: AuthKit.Device.deny_device_authorization(user, user_code)

  @doc """
  Polls a device code. See `AuthKit.Device.poll_device_token/2`.
  """
  def poll_device_token(device_code, opts \\ []),
    do: AuthKit.Device.poll_device_token(device_code, opts)

  def generate_email_token(user, context)
      when is_struct(user, @user) and context in ["login", "confirm", "reset_password"] do
    {encoded_token, user_token} = UserToken.build_email_token(user, context)
    Repo.insert!(user_token)
    encoded_token
  end

  def generate_login_token(user) when is_struct(user, @user) do
    generate_email_token(user, "login")
  end

  @doc """
  Logs the user in by magic link.

  There are two cases to consider:

  1. The user has already confirmed their email. They are logged in
     and the magic link is expired.

  2. The user has not confirmed their email. The user gets confirmed
     with `confirm_user_email/1`, which also removes any password set
     before the email was proven.
  """
  def verify_login_token(token) do
    with {:ok, query} <- UserToken.verify_magic_link_token_query(token) do
      case Repo.one(query) do
        {%{email_confirmed_at: nil} = user, _token} ->
          confirm_user_email(user)

        {user, token} ->
          Repo.delete!(token)
          {:ok, user, []}

        nil ->
          {:error, :not_found}
      end
    else
      _ -> {:error, :invalid_token}
    end
  end

  @doc """
  Confirms the email by consuming a `"confirm"` token.

  Pass `session_user: user` when the confirming request already holds that
  user's session. On an unconfirmed account this keeps the password and
  existing sessions, and deletes every `"confirm"` token for the user.

  Without a matching session (`:session_user` omitted, `nil`, or a
  different user), an unconfirmed account is confirmed with
  `confirm_user_email/1`, which removes the password and every token.
  An already confirmed account keeps its password; only the used token
  is deleted.
  """
  def verify_confirm_token(token, opts \\ []) do
    with {:ok, query} <- UserToken.verify_email_token_query(token, "confirm"),
         {user, token_record} <- Repo.one(query) do
      session_user = Keyword.get(opts, :session_user)

      same_session? =
        is_struct(session_user, @user) and not is_nil(user.id) and session_user.id == user.id

      cond do
        user.email_confirmed_at ->
          Repo.delete!(token_record)
          {:ok, user, []}

        same_session? ->
          confirm_user_email_keeping_credentials(user)

        true ->
          confirm_user_email(user)
      end
    else
      _ -> {:error, :invalid_token}
    end
  end

  @doc """
  Changes the password of a signed-in user.

  Checks `current_password` with `valid_password?/2`, stores the new one on
  the credential identity, and expires every other credential token. Pass
  the current session as `:except_token` so that session stays valid.
  The device-authorization attempt counter (`"device_attempt"`) is kept.
  `update_user_and_delete_all_tokens/2` cannot do this: it deletes every
  credential token, including the one for this request.
  """
  def change_password(user, current_password, new_password, opts \\ [])
      when is_struct(user, @user) do
    identity = get_user_identity_by_provider(user, "credential")

    if valid_password?(identity, current_password) == true do
      case check_password_length(new_password) do
        :ok ->
          identity
          |> change(password: AuthKit.Password.hash_pwd_salt(new_password))
          |> Repo.update!()

          expire_user_tokens(user, except_token: opts[:except_token])
          {:ok, user}

        {:error, changeset} ->
          {:error, changeset}
      end
    else
      {:error, :invalid_password}
    end
  end

  @doc """
  Sets a new password from a `"reset_password"` token.

  The reset proves the user owns the email, so the email is confirmed.
  Every credential token is expired. The device-authorization attempt
  counter (`"device_attempt"`) is kept. On an unconfirmed account
  `confirm_user_email/1` removes the old password first; the password from
  this reset is the one that remains.
  """
  def reset_password(token, password) when is_binary(password) do
    with {:ok, query} <- UserToken.verify_email_token_query(token, "reset_password"),
         {user, _token_record} <- Repo.one(query),
         :ok <- check_password_length(password) do
      hashed = AuthKit.Password.hash_pwd_salt(password)
      {:ok, user, _} = confirm_user_email(user)
      put_credential_password(user, hashed)
      expire_user_tokens(user)
      {:ok, user}
    else
      {:error, %Ecto.Changeset{} = changeset} -> {:error, changeset}
      _ -> {:error, :invalid_token}
    end
  end

  @doc """
  Confirms the user's email once they have proven they own it, through
  a magic link, a confirm link, or a verified email from an OAuth provider.

  Password sign-up does not verify the email, so on an unconfirmed
  account the password may have been set by someone else. Confirming
  removes the password identity and expires credential tokens, including
  sessions. The device-authorization attempt counter (`"device_attempt"`)
  is kept. Already confirmed users are returned unchanged.
  """
  def confirm_user_email(%{email_confirmed_at: nil} = user) when is_struct(user, @user) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    user
    |> change(email_confirmed_at: now)
    |> update_user_and_delete_all_tokens(delete_password: true)
  end

  def confirm_user_email(user) when is_struct(user, @user), do: {:ok, user, []}

  defp confirm_user_email_keeping_credentials(user) when is_struct(user, @user) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    case Ecto.Multi.new()
         |> Ecto.Multi.update(:user, change(user, email_confirmed_at: now))
         |> Ecto.Multi.delete_all(
           :confirm_tokens,
           UserToken.by_user_and_contexts_query(user, ["confirm"])
         )
         |> Repo.transaction() do
      {:ok, %{user: user}} -> {:ok, user, []}
      {:error, _op, reason, _changes} -> {:error, reason}
    end
  end

  @doc """
  Gets the user linked to the given provider identity, such as a
  Google `sub`.
  """
  def fetch_user_by_identity(provider, identity) do
    Repo.one(
      from u in AuthKit.Config.user_schema(),
        join: idn in assoc(u, :identities),
        where: idn.provider == ^to_string(provider) and idn.identity == ^identity
    )
  end

  @doc """
  Signs in `provider` from `profile` and stores `token_attrs` on that identity.

  `:email_verified` must come from a trusted provider adapter and never from raw client input.

  `:auto_signup` defaults to `false`. An identity for `{provider, identity}`
  returns that user and refreshes its tokens. Otherwise `:email_verified` must
  be `true`. Any other value returns `{:error, :email_not_verified}` and writes
  nothing. A verified email is trimmed and downcased, then looked up with
  `lower(email)` in the database.
  A match links the identity and confirms the email. With `:auto_signup` false
  and no match, returns `{:error, :user_not_found}` and writes nothing.
  `auto_signup: true` creates the user, links the identity, and confirms the
  email in one transaction.

  A missing `:identity`, or a verified profile with no email, returns
  `{:error, :invalid_profile}`. A conflict on `users_lower_email_index` or
  `identities_provider_identity_index` returns `{:error, %Ecto.Changeset{}}`.
  """
  @spec sign_in_with_oauth(String.t() | atom(), map(), map(), keyword()) ::
          {:ok, struct()}
          | {:error,
             :email_not_verified | :user_not_found | :invalid_profile | Ecto.Changeset.t()}
  def sign_in_with_oauth(provider, profile, token_attrs \\ %{}, opts \\ [])

  def sign_in_with_oauth(provider, profile, token_attrs, opts)
      when is_map(profile) and is_map(token_attrs) and is_list(opts) do
    with {:ok, identity} <- oauth_identity(profile) do
      case Repo.transaction(fn ->
             oauth_sign_in(to_string(provider), identity, profile, token_attrs, opts)
           end) do
        {:ok, user} -> {:ok, user}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  def sign_in_with_oauth(_provider, _profile, _token_attrs, _opts), do: {:error, :invalid_profile}

  @doc """
  Verifies the password.

  If there is no user or the user doesn't have a password, we call
  `AuthKit.Password.no_user_verify/0` to avoid timing attacks.
  """
  def valid_password?(%{password: hashed_password} = identity, password)
      when is_struct(identity, @identity) and byte_size(password) > 0 do
    AuthKit.Password.verify_pass(password, hashed_password)
  end

  def valid_password?(_, _) do
    AuthKit.Password.no_user_verify()
    false
  end

  defp validate_email(changeset, opts) do
    changeset
    |> update_change(:email, &AuthKit.Email.normalize/1)
    |> validate_required([:email])
    |> AuthKit.Auth.Params.validate_email_format()
    |> maybe_validate_unique_email(opts)
  end

  defp maybe_validate_unique_email(changeset, opts) do
    if Keyword.get(opts, :validate_email, true) do
      changeset
      |> unsafe_validate_unique(:email, AuthKit.Repo.repo())
      |> unique_constraint(:email)
      |> unique_constraint(:email, name: @lower_email_index)
    else
      changeset
    end
  end

  defp validate_password(changeset, opts) do
    changeset
    |> AuthKit.Auth.Params.validate_password_length()
    # Examples of additional password validation:
    # |> validate_format(:password, ~r/[a-z]/, message: "at least one lower case character")
    # |> validate_format(:password, ~r/[A-Z]/, message: "at least one upper case character")
    # |> validate_format(:password, ~r/[!?@#$%^&*_0-9]/, message: "at least one digit or punctuation character")
    |> maybe_hash_password(opts)
  end

  defp maybe_hash_password(changeset, opts) do
    hash_password? = Keyword.get(opts, :hash_password, true)
    password = get_change(changeset, :password)

    if hash_password? && password && changeset.valid? do
      changeset
      # Hashing could be done with `Ecto.Changeset.prepare_changes/2`, but that
      # would keep the database transaction open longer and hurt performance.
      |> put_change(:password, AuthKit.Password.hash_pwd_salt(password))
    else
      changeset
    end
  end

  ## Token helper

  @doc """
  Updates the user and deletes their credential tokens in one transaction.

  The device-authorization attempt counter (`"device_attempt"`) is
  rate-limit bookkeeping, not a credential, and is not deleted. Deleting
  the user still removes it through the `user_id` foreign key.

  ## Options

    * `:delete_password` - Also deletes the user's password identity.
      Defaults to `false`.
  """
  def update_user_and_delete_all_tokens(changeset, opts \\ []) do
    %{data: user} = changeset

    with {:ok, %{user: user, tokens_to_expire: expired_tokens}} <-
           Ecto.Multi.new()
           |> Ecto.Multi.update(:user, changeset)
           |> Ecto.Multi.all(:tokens_to_expire, tokens_to_expire_query(user, nil))
           |> Ecto.Multi.delete_all(:tokens, fn %{tokens_to_expire: tokens_to_expire} ->
             UserToken.delete_all_query(tokens_to_expire)
           end)
           |> maybe_delete_password(user, opts)
           |> Repo.transaction() do
      {:ok, user, expired_tokens}
    end
  end

  defp check_password_length(password) do
    changeset =
      {%{}, %{password: :string}}
      |> cast(%{password: password}, [:password])
      |> AuthKit.Auth.Params.validate_password_length()

    if changeset.valid?, do: :ok, else: {:error, changeset}
  end

  defp put_credential_password(user, hashed_password) do
    case get_user_identity_by_provider(user, "credential") do
      nil ->
        case link_identity(
               %{
                 user_id: user.id,
                 provider: "credential",
                 identity: user.id,
                 password: hashed_password
               },
               hash_password: false
             ) do
          {:ok, identity} ->
            identity

          {:error, changeset} ->
            raise Ecto.InvalidChangesetError, action: :insert, changeset: changeset
        end

      identity ->
        identity
        |> change(password: hashed_password)
        |> Repo.update!()
    end
  end

  defp expire_user_tokens(user, opts \\ []) do
    Repo.delete_all(tokens_to_expire_query(user, Keyword.get(opts, :except_token)))
  end

  # Credential rows only. `"device_attempt"` is the per-user user-code
  # miss counter. Deleting it here would let the signed-in account refill
  # its own guessing budget by changing or resetting its password, or by
  # confirming its email. The window expiry path is the reset that remains.
  # Account deletion still removes the row through the user foreign key.
  defp tokens_to_expire_query(user, except) do
    query =
      from t in AuthKit.Config.user_token_schema(),
        where: t.user_id == ^user.id and t.context != "device_attempt"

    case except do
      nil ->
        query

      token ->
        from t in query, where: t.context != "session" or t.token != ^token
    end
  end

  defp oauth_sign_in(provider, identity, profile, token_attrs, opts) do
    case fetch_user_by_identity(provider, identity) do
      %{} = user ->
        refresh_oauth_tokens(user, provider, identity, token_attrs)

      nil ->
        if profile_value(profile, :email_verified) == true do
          link_verified_oauth_user(provider, identity, profile, token_attrs, opts)
        else
          Repo.rollback(:email_not_verified)
        end
    end
  end

  defp link_verified_oauth_user(provider, identity, profile, token_attrs, opts) do
    with {:ok, email} <- oauth_email(profile),
         {:ok, user} <- find_or_insert_oauth_user(email, profile, opts),
         {:ok, _identity} <- insert_oauth_identity(user, provider, identity, token_attrs) do
      confirm_oauth_user(user)
    else
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  defp find_or_insert_oauth_user(email, profile, opts) do
    email = AuthKit.Email.normalize(email)

    case Repo.one(from u in @user, where: fragment("lower(?)", u.email) == ^email) do
      %{} = user ->
        {:ok, user}

      nil ->
        if Keyword.get(opts, :auto_signup, false) do
          insert_oauth_user(email, profile, opts)
        else
          {:error, :user_not_found}
        end
    end
  end

  defp insert_oauth_user(email, profile, opts) do
    struct(@user)
    |> cast(
      %{
        email: email,
        name: oauth_name(profile),
        avatar_url: profile_value(profile, :avatar_url)
      },
      [:email, :name, :avatar_url]
    )
    |> validate_required([:email, :name])
    |> validate_email(opts)
    # :validate_email false drops these. A duplicate email must still be a changeset.
    |> unique_constraint(:email)
    |> unique_constraint(:email, name: @lower_email_index)
    |> Repo.insert()
  end

  defp insert_oauth_identity(user, provider, identity, token_attrs) do
    attrs =
      token_attrs
      |> oauth_token_attrs()
      |> Map.merge(%{user_id: user.id, provider: provider, identity: identity})

    link_identity(attrs)
  end

  defp refresh_oauth_tokens(user, provider, identity, token_attrs) do
    attrs = oauth_token_attrs(token_attrs)

    case Repo.get_by(@identity, user_id: user.id, provider: provider, identity: identity) do
      nil ->
        Repo.rollback(:invalid_profile)

      row ->
        case update_identity_tokens(row, attrs) do
          {:ok, _row} -> Repo.preload(user, :identities, force: true)
          {:error, changeset} -> Repo.rollback(changeset)
        end
    end
  end

  defp confirm_oauth_user(user) do
    case confirm_user_email(user) do
      {:ok, user, _expired_tokens} -> user
      {:error, _op, reason, _changes} -> Repo.rollback(reason)
      {:error, reason} -> Repo.rollback(reason)
    end
  end

  defp oauth_token_attrs(token_attrs) do
    token_attrs
    |> Map.take([
      :access_token,
      :refresh_token,
      :access_token_expires_at,
      :refresh_token_expires_at,
      :scope,
      :id_token,
      :state,
      :provider_meta
    ])
    |> Enum.reject(fn {_key, value} -> is_nil(value) end)
    |> Map.new()
  end

  defp oauth_identity(profile) do
    case profile_value(profile, :identity) do
      id when is_integer(id) ->
        {:ok, Integer.to_string(id)}

      id when is_binary(id) ->
        id = String.trim(id)
        if id == "", do: {:error, :invalid_profile}, else: {:ok, id}

      _ ->
        {:error, :invalid_profile}
    end
  end

  defp oauth_email(profile) do
    case profile_value(profile, :email) do
      email when is_binary(email) ->
        email = AuthKit.Email.normalize(email)
        if email == "", do: {:error, :invalid_profile}, else: {:ok, email}

      _ ->
        {:error, :invalid_profile}
    end
  end

  defp oauth_name(profile) do
    case profile_value(profile, :name) do
      name when is_binary(name) -> String.trim(name)
      _ -> nil
    end
  end

  defp profile_value(profile, key) when is_atom(key), do: Map.get(profile, key)

  defp maybe_delete_password(multi, user, opts) do
    if Keyword.get(opts, :delete_password, false) do
      Ecto.Multi.delete_all(
        multi,
        :password,
        from(idn in AuthKit.Config.identity_schema(),
          where: idn.user_id == ^user.id and idn.provider == "credential"
        )
      )
    else
      multi
    end
  end
end
