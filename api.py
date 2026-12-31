import hmac
import os
import sqlite3

from flask import Blueprint, jsonify, request, url_for

from drift import compute_drift
from models import (
    create_device,
    delete_device,
    get_all_devices,
    get_backup,
    get_backups,
    get_device,
    get_ping_history,
    update_device,
    validate_device_data,
)

api = Blueprint('api', __name__, url_prefix='/api/v1')


@api.before_request
def require_api_key():
    """Reject requests without a valid Bearer token."""
    expected = os.environ.get('NETMONITOR_API_KEY')
    if not expected:
        return jsonify({'error': 'API key not configured on server'}), 500

    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return jsonify({'error': 'unauthorized'}), 401, {'WWW-Authenticate': 'Bearer'}

    provided = auth[7:].strip()
    if not hmac.compare_digest(provided.encode('utf-8'), expected.encode('utf-8')):
        return jsonify({'error': 'unauthorized'}), 401, {'WWW-Authenticate': 'Bearer'}


def device_to_json(row):
    """Return the public JSON form of a device, without SSH credentials."""
    status = row['status'] if 'status' in row.keys() else None
    return {
        'id': row['id'],
        'name': row['name'],
        'address': row['ip_address'],
        'netmiko_device_type': row['netmiko_device_type'],
        'status': status,
    }


def ping_to_json(row):
    """Serialize a ping_history row to its public JSON shape."""
    return {
        'id': row['id'],
        'status': row['status'],
        'response_time': row['response_time'],
        'checked_at': row['checked_at'],
    }


def backup_to_json(row, include_config=False):
    """Return the JSON form of a backup, with the config text only on request."""
    data = {
        'id': row['id'],
        'created_at': row['created_at'],
    }
    if include_config:
        data['config_text'] = row['config_text']
    else:
        data['size'] = row['size']
    return data


@api.route('/devices')
def list_devices():
    """Return all devices as a JSON array."""
    rows = get_all_devices()
    return jsonify([device_to_json(row) for row in rows])


def _norm(value):
    """Strip strings; leave other types (incl. None) untouched."""
    return value.strip() if isinstance(value, str) else value


# Fields that must be strings (or null) when supplied
_STRING_FIELDS = (
    'name', 'ip_address', 'device_type',
    'ssh_username', 'ssh_password', 'enable_secret', 'netmiko_device_type',
)


def _string_type_errors(data):
    """Return a '<field> must be a string' error for each non-string, non-null field."""
    return [
        f'{field} must be a string'
        for field in _STRING_FIELDS
        if data.get(field) is not None and not isinstance(data.get(field), str)
    ]


@api.route('/devices', methods=['POST'])
def create_device_json():
    """Create a device from a JSON body."""
    data = request.get_json(silent=True)
    if data is None:
        return jsonify({'error': 'request body must be valid JSON'}), 400
    if not isinstance(data, dict):
        return jsonify({'error': 'request body must be a JSON object'}), 400

    type_errors = _string_type_errors(data)
    if type_errors:
        return jsonify({'errors': type_errors}), 400

    device = {
        'name': _norm(data.get('name')),
        'ip_address': _norm(data.get('ip_address')),
        'device_type': _norm(data.get('device_type')) or 'Unknown',
        'ssh_username': _norm(data.get('ssh_username')) or None,
        'ssh_password': _norm(data.get('ssh_password')) or None,
        'enable_secret': _norm(data.get('enable_secret')) or None,
        'netmiko_device_type': _norm(data.get('netmiko_device_type')) or None,
    }

    errors = validate_device_data(device)
    if errors:
        return jsonify({'errors': errors}), 400

    try:
        new_id = create_device(device)
    except sqlite3.IntegrityError:
        return jsonify({'error': 'a device with this IP address already exists'}), 409

    new_row = get_device(new_id)
    response = jsonify(device_to_json(new_row))
    response.headers['Location'] = url_for('api.get_device_json', id=new_id)
    return response, 201


@api.route('/devices/<int:id>')
def get_device_json(id):
    """Return a single device as JSON, or a JSON 404 if it does not exist."""
    device = get_device(id)
    if device is None:
        return jsonify({'error': 'device not found'}), 404
    return jsonify(device_to_json(device))


@api.route('/devices/<int:id>', methods=['PUT'])
def update_device_json(id):
    """Replace a device's editable fields."""
    existing = get_device(id)
    if existing is None:
        return jsonify({'error': 'device not found'}), 404

    data = request.get_json(silent=True)
    if data is None:
        return jsonify({'error': 'request body must be valid JSON'}), 400
    if not isinstance(data, dict):
        return jsonify({'error': 'request body must be a JSON object'}), 400

    type_errors = _string_type_errors(data)
    if type_errors:
        return jsonify({'errors': type_errors}), 400

    # A missing key keeps the stored value.
    if 'ssh_password' in data:
        ssh_password = _norm(data.get('ssh_password')) or None
    else:
        ssh_password = existing['ssh_password']

    if 'enable_secret' in data:
        enable_secret = _norm(data.get('enable_secret')) or None
    else:
        enable_secret = existing['enable_secret']

    device = {
        'name': _norm(data.get('name')),
        'ip_address': _norm(data.get('ip_address')),
        'device_type': _norm(data.get('device_type')) or 'Unknown',
        'ssh_username': _norm(data.get('ssh_username')) or None,
        'ssh_password': ssh_password,
        'enable_secret': enable_secret,
        'netmiko_device_type': _norm(data.get('netmiko_device_type')) or None,
    }

    errors = validate_device_data(device)
    if errors:
        return jsonify({'errors': errors}), 400

    try:
        update_device(id, device)
    except sqlite3.IntegrityError:
        return jsonify({'error': 'a device with this IP address already exists'}), 409

    return jsonify(device_to_json(get_device(id))), 200


@api.route('/devices/<int:id>', methods=['DELETE'])
def delete_device_json(id):
    """Delete a device, or return a JSON 404 if it does not exist."""
    device = get_device(id)
    if device is None:
        return jsonify({'error': 'device not found'}), 404
    delete_device(id)
    return '', 204


@api.route('/devices/<int:device_id>/history')
def get_device_history(device_id):
    """Return a device's ping history, newest first."""
    if get_device(device_id) is None:
        return jsonify({'error': 'device not found'}), 404
    rows = get_ping_history(device_id)
    return jsonify([ping_to_json(row) for row in rows])


@api.route('/devices/<int:device_id>/backups')
def get_device_backups(device_id):
    """Return a device's backups, newest first, without the config text."""
    if get_device(device_id) is None:
        return jsonify({'error': 'device not found'}), 404
    rows = get_backups(device_id)
    return jsonify([backup_to_json(row) for row in rows])


@api.route('/devices/<int:device_id>/backups/<int:backup_id>')
def get_device_backup(device_id, backup_id):
    """Return a single backup including its config text."""
    if get_device(device_id) is None:
        return jsonify({'error': 'device not found'}), 404
    backup = get_backup(device_id, backup_id)
    if backup is None:
        return jsonify({'error': 'backup not found'}), 404
    return jsonify(backup_to_json(backup, include_config=True))


@api.route('/devices/<int:device_id>/drift')
def get_device_drift(device_id):
    """Return the drift between two of a device's backups."""
    if get_device(device_id) is None:
        return jsonify({'error': 'device not found'}), 404

    backups = get_backups(device_id)
    if len(backups) < 2:
        return jsonify({'error': 'at least two backups are required to compute drift'}), 400

    from_id = request.args.get('from', type=int)
    to_id = request.args.get('to', type=int)

    # Missing or invalid ids fall back to the two newest backups.
    old_row = get_backup(device_id, from_id)
    if old_row is None:
        old_row = get_backup(device_id, backups[1]['id'])
    new_row = get_backup(device_id, to_id)
    if new_row is None:
        new_row = get_backup(device_id, backups[0]['id'])

    result = compute_drift(old_row['config_text'], new_row['config_text'])
    return jsonify({
        'device_id': device_id,
        'from': {'id': old_row['id'], 'created_at': old_row['created_at']},
        'to': {'id': new_row['id'], 'created_at': new_row['created_at']},
        'identical': result['identical'],
        'added': result['added'],
        'removed': result['removed'],
        'diff': result['lines'],
    })
