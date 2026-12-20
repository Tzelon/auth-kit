defmodule AuthKit.EmailConfirmationTest do
  use AuthKit.ConnCase, async: false

  alias AuthKit.Auth
  alias AuthKit.Auth.SignUp
  alias AuthKit.Fixtures
  alias AuthKit.Test.Identity
  alias AuthKit.Test.UserToken

  test "a confirm token proves the email and drops the password set before that", %{conn: conn} do
    parent = self()

    conn =
      SignUp.sign_up_email(
        conn,
        %{"name" => "Amos", "email" => "amos@sked.co", "password" => "12345678"},
        send_confirm_email: fn token -> send(parent, {:token, token}) end
      )

    assert_received {:token, confirm_token}
    signup_session = get_session(conn, :user_token)
    user = Auth.fetch_user_by_session_token(signup_session)
    refute user.email_confirmed_at
    assert Repo.get_by(Identity, user_id: user.id, provider: "credential")

    conn = SignUp.confirm_email(build_conn(), %{"token" => confirm_token})

    confirmed = Auth.fetch_user_by_session_token(get_session(conn, :user_token))
    assert confirmed.id == user.id
    assert confirmed.email_confirmed_at
    refute Repo.get_by(Identity, user_id: user.id, provider: "credential")
    refute Auth.fetch_user_by_session_token(signup_session)
    assert Repo.aggregate(UserToken, :count) == 1

    conn = SignUp.confirm_email(build_conn(), %{"token" => confirm_token})
    assert redirected_to(conn) == "/users/log-in?error=INVALID_TOKEN"
  end

  test "confirming an already confirmed user keeps the password", %{conn: conn} do
    {user, password} = Fixtures.confirmed_user_with_password_fixture()
    confirmed_at = user.email_confirmed_at
    token = Auth.generate_email_token(user, "confirm")

    conn = SignUp.confirm_email(conn, %{"token" => token})

    signed_in = Auth.fetch_user_by_session_token(get_session(conn, :user_token))
    assert signed_in.email_confirmed_at == confirmed_at

    identity = Repo.get_by!(Identity, user_id: user.id, provider: "credential")
    assert Auth.valid_password?(identity, password)

    conn = SignUp.confirm_email(build_conn(), %{"token" => token})
    assert redirected_to(conn) == "/users/log-in?error=INVALID_TOKEN"
  end

  test "confirming with the same user's session keeps the password and sessions" do
    {user, password} = Fixtures.user_with_password_fixture()
    session = Auth.generate_session_token(user)
    confirm_token = Auth.generate_email_token(user, "confirm")
    earlier_confirm = Auth.generate_email_token(user, "confirm")

    assert {:ok, confirmed, []} = Auth.verify_confirm_token(confirm_token, session_user: user)
    assert confirmed.id == user.id
    assert confirmed.email_confirmed_at

    identity = Repo.get_by!(Identity, user_id: user.id, provider: "credential")
    assert Auth.valid_password?(identity, password)
    assert Auth.fetch_user_by_session_token(session).id == user.id

    assert {:error, :invalid_token} = Auth.verify_confirm_token(confirm_token)
    assert {:error, :invalid_token} = Auth.verify_confirm_token(earlier_confirm)
  end

  test "confirming with a different user's session drops the password and expires sessions" do
    {user, _password} = Fixtures.user_with_password_fixture()
    {other_user, _other_password} = Fixtures.user_with_password_fixture()
    session = Auth.generate_session_token(user)
    confirm_token = Auth.generate_email_token(user, "confirm")

    assert {:ok, confirmed, expired} =
             Auth.verify_confirm_token(confirm_token, session_user: other_user)

    assert confirmed.email_confirmed_at
    refute Repo.get_by(Identity, user_id: user.id, provider: "credential")
    refute Auth.fetch_user_by_session_token(session)
    assert Enum.any?(expired, &(&1.context == "session"))
  end

  test "confirming without a matching session drops the password and expires sessions" do
    {user, _password} = Fixtures.user_with_password_fixture()
    session = Auth.generate_session_token(user)
    confirm_token = Auth.generate_email_token(user, "confirm")

    assert {:ok, confirmed, expired} = Auth.verify_confirm_token(confirm_token)
    assert confirmed.email_confirmed_at
    refute Repo.get_by(Identity, user_id: user.id, provider: "credential")
    refute Auth.fetch_user_by_session_token(session)
    assert Enum.any?(expired, &(&1.context == "session"))

    {nil_session_user, _password} = Fixtures.user_with_password_fixture()
    nil_session = Auth.generate_session_token(nil_session_user)
    nil_token = Auth.generate_email_token(nil_session_user, "confirm")

    assert {:ok, confirmed, expired} =
             Auth.verify_confirm_token(nil_token, session_user: nil)

    assert confirmed.email_confirmed_at
    refute Repo.get_by(Identity, user_id: nil_session_user.id, provider: "credential")
    refute Auth.fetch_user_by_session_token(nil_session)
    assert Enum.any?(expired, &(&1.context == "session"))
  end

  test "confirming an already confirmed user with a session keeps the password and sessions" do
    {user, password} = Fixtures.confirmed_user_with_password_fixture()
    confirmed_at = user.email_confirmed_at
    session = Auth.generate_session_token(user)
    token = Auth.generate_email_token(user, "confirm")

    assert {:ok, confirmed, []} = Auth.verify_confirm_token(token, session_user: user)
    assert confirmed.email_confirmed_at == confirmed_at

    identity = Repo.get_by!(Identity, user_id: user.id, provider: "credential")
    assert Auth.valid_password?(identity, password)
    assert Auth.fetch_user_by_session_token(session).id == user.id
    assert {:error, :invalid_token} = Auth.verify_confirm_token(token)
  end

  test "confirming an already confirmed user without a session keeps the password and sessions" do
    {user, password} = Fixtures.confirmed_user_with_password_fixture()
    confirmed_at = user.email_confirmed_at
    session = Auth.generate_session_token(user)
    token = Auth.generate_email_token(user, "confirm")

    assert {:ok, confirmed, []} = Auth.verify_confirm_token(token, session_user: nil)
    assert confirmed.email_confirmed_at == confirmed_at

    identity = Repo.get_by!(Identity, user_id: user.id, provider: "credential")
    assert Auth.valid_password?(identity, password)
    assert Auth.fetch_user_by_session_token(session).id == user.id
    assert {:error, :invalid_token} = Auth.verify_confirm_token(token)
  end
end
